# neXus — Current State

Checkpoint of 2026-11-29 against `origin/main` at `94e11e87`; ships through 2026-11-29 03:53 are merged.
`project/QUEUE.md` and its tool-managed data own delivery state; repository
source proves implementation, not the current deployment or device health.

## Product today

UI2 is the maintained Java/React product; repository schema is **V278**.
Inventory, configuration, compliance, encrypted backups, Operations, Policy,
lifecycle and security checks, Packet Analysis and device system logs use
masked `aiview` projections. Restore from the UI remains disabled. Sign-in uses
Active Directory through a service bind (V204/V205). Check Point policy
collection is chunked by domain and changed-only on schedule; a partial
collection never replaces a complete snapshot. Management policy is configured
intent, never proof of gateway enforcement. License, contract and Live Patch
reads run fleet-wide, and advisories are matched from a fixed-source intake
through the proxy. Scheduled jobs run again since 2026-11-10, each family with
an audited switch (V203). Cisco ASA and FortiGate have identity, HA facts and failover readiness (V209/V210). Backup: own pod, 2026-11-23. Authority: [NSPM decision](docs/design/PO_DECISION_RECORD_2026_10_09_NSPM_WAVE1.md).

## Active build

`NXS-LOCAL-0427` — **AUTOMATED_VALIDATED** (2026-11-29): Policy Insights list and detail answer Palo Alto (service side), ASA/FortiGate and zone matrix oracle tests, Reports CLI parity, aiview sweeps. `0426`: the root local-admin identity is no longer treated as the masked persona (G996), Check Point show-changes cursor bound, I5 merges in proposals. `0425`: zone matrix zone definition gaps (V276), ZM-01 evidence report in Reports (V277), ZM-39 heap ceiling (V278), Check Point ICMP services, log detection UI, sign-out masking reset. `0424`: event trigger building blocks as pure code only (verifiers, kill switch, status panel; no listener, route or pod; design DRAFT). Log detection P1 in shadow (V272/V273); MC health read off (V271).
ships since 2026-11-18 are `NXS-LOCAL-0392`-`0427`. `NXS-LOCAL-0391` (release queue) stays IN_PROGRESS.
`NXS-LOCAL-0383` (enterprise alignment phase 0) stays IN_PROGRESS: directory sign-in, JSON logs, metrics, CodeQL, Spring Security 1-5 landed; SAML off until ADFS metadata exists.

Until 2026-11-18: ASA readiness on for all five pairs, Traffic and ARP check signed off (V249), Panorama change-actor trial on, Policy installation P1 monitoring live. Drafts only: policy installation P2-P4, ASA failover execution.

Since 2026-11-18: Script Execution slices 1-3 (V251, V258, V266), static route R0 reads only (V252), ASA saved-state relation (V253), VSX chassis and VS0 failover (V255/V256/V265), CP per-VS policy gate (V254), failover authority recheck (V260), database roles step 0 (V261), policy chunk garbage collection (V262), window-preserving requeue (V263), HA & failover screen redesign, ASA/FortiGate cutover lookup. The Estate view is read-only and paused. Backup cutover not performed.

Open PO decisions: product name; narrowing the ASA identity ACEs; the off-host recovery target; ADFS metadata; the deploy scan parallelism; the OP.x/CON.x/D-V list in `project/QUEUE.md`. Open in item notes: Script Execution S3.5c wording, aiview and failover free text or job transcripts, the recertification council. DRAFTs await answers, nothing decided: zone matrix ASA/FortiGate amendment, FortiOS lookup validation read, Policy Insights P3 counter samples.

Failover execution plan PRs 1–10 landed (V133–V143); Check Point and Palo
Alto pilot runs finished DONE/SUCCEEDED on 2026-10-22. The
mutation switch authorizes nothing by itself: typed request, approval, fresh
readiness, one fleet mutation and uncertain-outcome fencing still apply.
Authority: [2026-10-06 decision](docs/design/PO_DECISION_RECORD_2026_10_06_FAILOVER_EXECUTION_ESTATE.md),
[execution plan](docs/design/FAILOVER_EXECUTION_PLAN.md).

## Runtime and scheduling

Module runtime/endpoint ownership landed (V128/V129/V131): policy,
configuration and compliance have dedicated pods; other job modules remain
under controlled general-worker ownership. Full module-per-pod migration is
still in progress under the [runtime contract](docs/design/MODULE_POD_RUNTIME_CONTRACT.md).
Pre-deploy release snapshots support guarded rollback; isolated pre-merge
preview e2e checks the candidate with masked evidence and fails on page/API 4xx.
Release also applies the committed manifests of the policy, service,
configuration, compliance and worker modules. Development mode ended on 2026-11-10: the manifest carries
`UI2_SCHEDULING_ENABLED=true` and each job family has its own audited switch. Device polling/admission windows begin at **00:00 / 06:00 / 12:00 / 18:00
Europe/Istanbul** (default 60-minute windows). Superseded in part ([PO
2026-10-20](docs/design/PO_DECISION_RECORD_2026_10_20_ADMIN_MANUAL_JOBS_AND_BUSINESS_HOURS.md)):
manual jobs of `security_admin`/`operation_admin` are never held to the windows
and ask for a confirmation inside business hours (08:00–20:00); operator,
aiview and every scheduled job keep the windows. Full scheduled fleet backups
and daily MDS export instead run **once daily at 02:00 Europe/Istanbul**
(PO 2026-10-10, PR #570; admission 02:00–02:59, no missed-day backlog).
Backup retention is **7 days** (PO 2026-10-12; stored policy not queried).
See the [backup incident](docs/design/INCIDENT_2026_10_10_BACKUP_FREQUENCY_DISK_FULL.md).

## Packet Analysis and Data Sanitizer

`packet_analysis_shell` — **AUTOMATED_VALIDATED**: cases, streamed upload, RBAC,
dedicated `ui2-packet-analysis` worker with the real engine, read-only DuckDB
detail views, CLI parity, React workspace. aiview may run analyses (masked,
never raw). The first production run (2026-10-18) failed saving its result
(engine version CHECK) and was fixed; no successful production run is recorded
since. Not REAL_ENV_VALIDATED. Authority:
[port contract](docs/design/PACKET_ANALYSIS_PORT_CONTRACT.md).

`data_sanitizer` — **AUTOMATED_VALIDATED**: keyed engine for pcap/pcapng, text,
CSV/XLSX and JSON with an encrypted reversible vault (V156); its serial and
known-identity passes are shared with the masked system-log view. Packet
Analysis and log-export hooks are off by default. Not REAL_ENV_VALIDATED.
Authority: [contract](docs/design/DATA_SANITIZER_CONTRACT.md).

## Open items and validation boundaries

- NSPM wave 2 and 3 and per-device job serialization are not merged here.
- Support bundles: all vendors built; vendor upload untested against real vendor hosts; PO-attended pilot open.
- Database roles: the grant function is on V363, but the module roles are not created live yet (only `ui2_app` and `ui2_migrate` exist in `pg_roles`; every pod logs in as `ui2_app`; freeze candidate `docs/design/DATABASE_ROLES_AND_DATA_OWNERSHIP_DESIGN_2026_11_14.md`). Module pods: the backup pod runs and owns its `module_runtime_control` row (fallback false, read live 2026-12-07); the policy pod runs with one replica live while its manifest starts it disabled (`replicas: 0`) on a first creation. Module independence phase 2 step 5 (truth sync, per-module grants for the tables created since V253): `docs/design/MODULE_INDEPENDENCE_PHASE2_2026_12_07.md`.
- Verify: the first ASA saved-state relations (the MDS export half is verified by the PO); the first policy chunk garbage collection counts. Counts-only run sheet (DRAFT): `docs/design/P1_COUNTS_ONLY_RUN_SHEET_2026_11_26.md`.
- Open follow-ups: nightly e2e fails on a Platform status warning; cisa_kev fetch refused during a deploy; Trivy cache claim; failover four-eyes check.
- Masking residual gaps: closed in rules by logmask-v7/v8 (queued), not measured
  on a real masked sample (`masking_residual_gaps_system_log_and_sanitizer`);
  aiview sweep: rounds 10 and 12 and further planes, automated only (`aiview_masking_leak_audit`); three packet compare and topology defects are pinned open (`aiview_packet_compare_topology_masking_defects`). The PO's sign-out check of the masking reset is open.
- Real-env validation of the worker manifest sync
  (`manifest_drift_service_worker_configuration_policy`) and the Check Point aiview readiness script client error
  (`cp_aiview_readiness_script_client_error`) are open follow-ups.
- CVE exceptions are time-boxed in `security/baseline.yaml`: reviewed 2026-11-28, next review 2026-12-12 (`cve_acceptances_review_2026_12_12`). glibc waits for a Red Hat fix (`ubi_base_glibc_fix_pending`). Acceptance is not remediation.
