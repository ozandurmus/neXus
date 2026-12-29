# Backlog truth audit, 2026-12-29

Status: audit record (not a contract; it authorizes nothing).

Product Owner question of 2026-12-29: how many of the open backlog items are already implemented. Every row of
`project/QUEUE.md` under "Now", "Next" and "Open backlog" was checked against this branch's base, commit `2aaef54f6d`.

## Method and limits

- Evidence is a file, a test, a commit or a recorded document on that commit. History notes were not taken as proof.
- No test was run for this audit. "With tests" means the test files exist; the delivery pipeline runs them.
- Work that sits only on an unshipped lane branch is not counted as built.
- The class says what is in the repository, not whether it works on the real estate.
- `BUILT`: everything the item promises is on main with tests. `PARTLY`: some of it. `NOT_STARTED`: a code item with
  nothing on main, also when it is blocked. `NOT_CODE`: what is left is a decision, an outside input, a measurement or a
  real-environment run. `UNKNOWN`: could not tell.
- An epic with open `[PO]` or `[REAL-ENV]` sub-items stays open (epic split of 2026-11-29), so it is not `BUILT`.

## Counts

| Class | All rows | Of them: the 124 "Open backlog" items |
| --- | ---: | ---: |
| `BUILT` | 4 | 3 |
| `PARTLY` | 35 | 35 |
| `NOT_STARTED` | 21 | 21 |
| `NOT_CODE` | 66 | 65 |
| `UNKNOWN` | 0 | 0 |
| Total | 126 | 124 |

This audit closed three of them as `automated_validated` (`policy_insights_p2`, `script_run_launcher_stdout_race`,
`tdb_recurring_20aba4cb9a2d`), so 121 stay open. Each `PARTLY` item carries its missing part in its history note.

The two extra rows are the "Now" build record (`NXS-LOCAL-0427`) and the "Next" item
(`recovery_offhost_key_custody`, which the backlog holds as deferred).

**Already implemented.** 4 rows are `BUILT`. In 42 more rows marked `NOT_CODE` the engineering part is already on main
and only a run, a measurement, an answer or an outside step is left. The other 24 `NOT_CODE` rows are decisions or
inputs with no engineering delivered for them. So 46 of 126 rows need no further code as the items are written today,
apart from whatever a run or an answer brings up.

## All rows

"Code on main" applies to `NOT_CODE` rows.

| Id | Priority | Class | Code on main | Evidence | Missing or waits for |
| --- | --- | --- | --- | --- | --- |
| `tdb_recurring_20aba4cb9a2d` | P1 | BUILT | - | commit 12c8512bb8 (option A of the root cause); `SshOneConnectionPerLoginTest`, `SshDisconnectMessageTest` | Nothing in code. No real trial on the affected router is recorded. |
| `aci_segmentation_step1` | P1 | PARTLY | - | commit 3ea02652; `V217__cutover_assessment.sql`; `CutoverAssessmentOracleTest` | Step 2a watch storage, routes and marker attribution (sub-items below) are not built; they wait for the freeze of `docs/design/ACI_CUTOVER_WATCH_AMENDMENT_2026_11_30.md`. |
| `enterprise_phase0_logging_monitoring_scans` | P1 | PARTLY | - | `JsonLogFormatter`, `CorrelationIdFilter`, `HealthController`; `.github/workflows/codeql.yml` | Question pack, trace propagation, one secrets provider, host scan mapping; on PO hold. |
| `log_detection_engine_design_open_questions` | P1 | PARTLY | - | `docs/design/LOG_DETECTION_ENGINE_DESIGN_2026_11_24.md`; `LogDetectionServiceTest` | Boot-burst detector, HA-role window and segments; the order follows the shadow review. |
| `path_analysis_phase_b__p1_tufin_oracle_access` | P1 | PARTLY | - | `TufinPathClient.java`, `TufinPathClientTest`; `docs/design/PO_DECISION_RECORD_2026_12_23_TUFIN_DIRECT_QUERY.md` | Frozen security review and exact-request gate, and a measurement record. |
| `path_analysis_phase_b__p3_semantics_freeze_registry` | P1 | PARTLY | - | `TopologySourceRepository`, `TopologySourceStorageTest`, `NetscalerReadTest` | The vendor-semantics document is still DRAFT and the TS-1 architecture test does not exist. |
| `policy_change_event_trigger` | P1 | PARTLY | - | `EventTriggerPolicyRunner`, `EventTriggerPolicyRunnerPostgresTest`, V291 | Fact check and pilot measurement; the design is still DRAFT and the switches are off. |
| `policy_change_event_trigger__intake_pod` | P1 | PARTLY | - | syslog receiver inside the service (`deploy/ui2/50-service-deployment.yaml`) | No separate intake pod manifest; the PO keeps or replaces question Q8. |
| `policy_change_event_trigger__scheduling_safeguards` | P1 | PARTLY | - | V291; `EventTriggerClaimColumnPostgresTest`, `EventTriggerPolicyRunnerPostgresTest` | Safeguard 2 (frequency cap on the gate row) only; a PO-authorised step. |
| `policy_collection_gaps__asa_fgt_schedule_build` | P1 | PARTLY | - | commits fafb364b4a, 3c6c734013; `AsaTimeRangeParserTest` | ASA periodic ranges, device time zones and the offset rule; the contract is DRAFT although this part already landed. |
| `policy_editing_engine` | P1 | PARTLY | - | `EditCompiler`, `PanEditCompiler`, `EditOperation`, V470, V474 | Only add-rule and set-comment: extend, disable/delete through this engine, end date, name formats and the request screen are missing. |
| `rule_change_jobs` | P1 | PARTLY | - | `ui2/worker-change`, `docs/design/RULE_CHANGE_JOBS_PROOF_LIST_2026_12_27.md`; commits 6ad52cd163, 2aaef54f6d | Step S6 (cleanup runs open a job) is not built and no successful real write ladder is recorded. |
| `rule_recertification_campaigns` | P1 | PARTLY | - | ROU ledger classes `RouLedgerDayIntake`, `RouCoverageService`; `PolicyRecertificationBridge` is an unwired seam | The campaign lifecycle itself is not built (`docs/design/RULE_RECERTIFICATION_CONTRACT.md` is DRAFT). |
| `rule_recertification_campaigns__rou_ledger_l5_l6_intake` | P1 | PARTLY | - | `RouLedgerDayIntake`, `RouCoverageService`, `RouCoverageServiceTest` | Nothing in production calls `setCoverageRecompute`, so uploaded days get no coverage words. |
| `rule_recertification_campaigns__rou_ledger_l5_s2_collapse_values` | P1 | PARTLY | - | `ObservedValueSetSealer`, `RouLedgerDayIntakeValueSetsTest` | S2 marginals and source collapse wait for the PO volume method; the coverage wiring is missing. |
| `script_execution_module` | P1 | PARTLY | - | commits f141bb2b, 084c89d7; `ScriptExecutionContractPinsTest` | PowerShell scripts are refused (no pinned offline package); the real-environment run is open. |
| `tdb_recurring_4c102c597ebe` | P1 | PARTLY | - | commits 9510a12c23, 555f111a17; `PanAnswerShape` | Only one recorded summary shape is parsed; the lock-list shape is unconfirmed on a real manager. |
| `tdb_recurring_eb2f90062a02` | P1 | PARTLY | - | `HeapExhaustedAdvice`; single-flight parse in `LocalFirewallPolicyService` | Rule counts and metadata still hold the full parsed policy; heavy requests are unbounded; cause unproven. |
| `tdb_recurring_ec4d4cc9ebb3` | P1 | PARTLY | - | commit 12e3a11cdb; `PaloAltoBackupExecutorTest` (reason now kept) | A firewall backup still stores nothing when the CLI sign-in fails (PO choice, option B). |
| `topology_sources_apic_citrix_f5` | P1 | PARTLY | - | commits 1a75d0de47, 555f111a17; `LoadBalancerForwarding.java`, `PathEngineLoadBalancerTest` | Lane 2 of the load balancer hop contract (Citrix forwarding modes, route distance and state) is not parsed or stored; F5 pool parsers and scheduled F5 read are open. |
| `aci_segmentation_step1__step2a_marker_attribution` | P1 | NOT_STARTED | - | no attribution code under `ui2`; same DRAFT amendment | Marker attribution; waits for the freeze and watch storage. |
| `aci_segmentation_step1__step2a_watch_storage` | P1 | NOT_STARTED | - | no watch code under `ui2`; `docs/design/ACI_CUTOVER_WATCH_AMENDMENT_2026_11_30.md` DRAFT | Watch storage and routes; waits for the amendment freeze. |
| `cyberark_archive_key_custody` | P1 | NOT_STARTED | - | no CyberArk code; `docs/design/RECOVERY_OFFHOST_AND_KEY_CUSTODY_DESIGN_2026_11_14.md` | Waits for the PO to release the hold and a frozen contract. |
| `rule_recertification_campaigns__rou_ledger_l11_counters` | P1 | NOT_STARTED | - | `RouLedgerDayCoverage.java` says the two words are not produced; no ROU-L13 test | Counter-covered days; can follow the coverage wiring (Check Point zero counters cover nothing). |
| `tdb_recurring_204184638631` | P1 | NOT_STARTED | - | not on main; fix commit sits on the unshipped lane branch G3028 (`PanRunDriver` on main still reads pending changes) | Waits for that branch to ship, then one real job. Do not build it again. |
| `tdb_recurring_65e8bf1f0b8c` | P1 | NOT_STARTED | - | same transport code; `docs/design/ROOT_CAUSE_RECURRING_65e8bf1f0b8c_2026_12_27.md` | Same as d55ac86ead71. |
| `tdb_recurring_d55ac86ead71` | P1 | NOT_STARTED | - | `PanXmlApiTransport` sets no connect timeout; `docs/design/ROOT_CAUSE_RECURRING_d55ac86ead71_2026_12_19.md` | Waits for PO approval of the timeout and retry change, or a reachability fix. |
| `aci_segmentation_step1__bank_inputs` | P1 | NOT_CODE | no | no PO record with the header sample or date | Bank inputs. |
| `aci_segmentation_step1__real_env_segment` | P1 | NOT_CODE | yes | `docs/design/ACI_STEP1_REAL_ENV_ACCEPTANCE_CHECKLIST_2026_11_26.md` | PO run. |
| `aiview_masking_leak_audit` | P1 | NOT_CODE | yes | `tools/security/aiview_leak_audit`; `Aiview*SweepTest` | Live counts probe and the read-model decision (sub-items). |
| `aiview_masking_leak_audit__live_probe` | P1 | NOT_CODE | yes | probe tool exists, no counts | PO-approved live run. |
| `aiview_masking_leak_audit__read_model_po` | P1 | NOT_CODE | no | only an engineering default | PO record. |
| `asa_fortigate_policy_model` | P1 | NOT_CODE | yes | `AsaLookupOracleTest`, `FortiGateLookupOracleTest`, `HaPolicyPairingOracleTest` | PO answers and the PO real-environment checklist (sub-items). |
| `asa_fortigate_policy_model__fortios_read_po` | P1 | NOT_CODE | yes | commit f5c738d5a0 enabled both pins; no PO read approval or ratification found | PO answer on A0-FG-11/19 (the done line is met in code, the question is not). |
| `asa_fortigate_policy_model__hapol1_comment_po` | P1 | NOT_CODE | yes | `HaPolicyPairing.java` still hashes the comment | PO answer. |
| `asa_fortigate_policy_model__real_env_checklist` | P1 | NOT_CODE | yes | checklist is DRAFT, no result | PO run. |
| `failover_controlled_execution__fortigate_execution` | P1 | NOT_CODE | yes | commits 16b6c3813f, ad6fbe2fa2; `docs/design/FAILOVER_EXECUTION_FORTIGATE_CONTRACT_2026_12_02.md` | PO-attended pair run with role confirmation; recorded runs ended unconfirmed. |
| `log_detection_p1_shadow_validation` | P1 | NOT_CODE | yes | commit 842ff7cb58; `LogDetectionServiceTest` | PO review of shadow findings. |
| `path_analysis_phase_b__p2_baseline_measurement` | P1 | NOT_CODE | yes | `PathComparator.java`, V440, V454 | Repeat comparison, triage and the baseline report. |
| `policy_change_event_trigger__cp_pilot` | P1 | NOT_CODE | yes | no measurement record | 14-day real pilot. |
| `policy_change_event_trigger__fact_check` | P1 | NOT_CODE | no | waived for the pilot only (`docs/design/PO_DECISION_RECORD_2026_11_30_EVENT_TRIGGER_CP_PILOT_FACT_CHECK_WAIVER.md`) | PO-run one-day SIEM check. |
| `policy_collection_gaps` | P1 | NOT_CODE | yes | V221, V229; `PanPredefinedApplicationsOracleTest`; `docs/design/POLICY_COLLECTION_GAPS_LIVE_MEASUREMENT_2026_11_17.md` | PO counts run and widening answer (sub-items); the item target text is out of date. |
| `policy_collection_gaps__pre12_counts` | P1 | NOT_CODE | yes | `scripts/measurement/pan_vsys_zone_sets_pre12` | PO-session counts run. |
| `policy_collection_gaps__pre12_widen_po` | P1 | NOT_CODE | no | no answer recorded | PO answer after the counts. |
| `policy_insights_cleanup__s13_w1_trialed_script_promotion` | P1 | NOT_CODE | no | `docs/design/POLICY_INSIGHTS_CLEANUP_WORKFLOWS_DESIGN_2026_12_18.md` section 10: not authorised | PO decision record, a manual trial and the W gates. |
| `policy_insights_p3__cp_retention_read_measurement` | P1 | NOT_CODE | yes | `CpHitCountRetentionMeasurement`; `docs/design/ROOT_CAUSE_CP_RETENTION_EMPTY_ANSWER_2026_12_18.md` | The approved fourth attempt and its record. |
| `recertification_council` | P1 | NOT_CODE | no | `docs/design/RULE_RECERTIFICATION_COUNCIL_PACKET_2026_11_25.md` | PO session convenes the council. |
| `recertification_council__convene` | P1 | NOT_CODE | no | no council output under `docs/design` | PO session. |
| `recovery_offhost_key_custody` | P1 | NOT_CODE | no | `docs/design/RECOVERY_OFFHOST_AND_KEY_CUSTODY_DESIGN_2026_11_14.md` (superseded, per history note) | Superseded by key custody items; still shown as roadmap "Next". |
| `rule_recertification_campaigns__bank_q6_q16` | P1 | NOT_CODE | no | contract section 14.2 lists both as waiting | Bank inputs Q6 and Q16. |
| `rule_recertification_campaigns__rev3_freeze` | P1 | NOT_CODE | no | contract status is DRAFT | Council answers and PO freeze. |
| `rule_recertification_campaigns__rou_ledger_l10_real_env` | P1 | NOT_CODE | yes | no MATCH/MISMATCH record | Operator backfill and 14 daily uploads. |
| `rule_recertification_campaigns__rou_ledger_l1_l3_measure` | P1 | NOT_CODE | no | `docs/design/ROU_CHECK_POINT_SPLUNK_EXPORT_MEASUREMENT_2026_11_30.md`, `docs/design/ROU_MEMORY_MEASUREMENT_2026_11_30.md` | Only the sizing record (L1): an operator query. |
| `script_execution_module__real_env_run` | P1 | NOT_CODE | yes | checklist DRAFT, no result | PO run. |
| `system_log_template_census_run` | P1 | NOT_CODE | yes | `scripts/measurement/log_template_census/run_in_pod.sh` | PO-run census and report review. |
| `verify_first_scheduled_mds_export_and_asa_saved_state` | P1 | NOT_CODE | yes | MDS half in `docs/design/PO_DECISION_RECORD_2026_11_23_P1_MIDDAY_ANSWERS.md`; `AsaConfigRelationMaskShapesTest` | ASA counts run. |
| `verify_first_scheduled_mds_export_and_asa_saved_state__asa_counts_run` | P1 | NOT_CODE | yes | `docs/design/P1_COUNTS_ONLY_RUN_SHEET_2026_11_26.md` section 4 | PO-session run. |
| `zone_matrix_delivery` | P1 | NOT_CODE | yes | `ZoneMatrixAsaFgtRunsTest`, `ZoneMatrixEvaluatorOracleTest` | Bank inputs, exception record amendment, PO acceptance run (sub-items). |
| `zone_matrix_delivery__bank_inputs` | P1 | NOT_CODE | no | only an interim staleness value | Bank inputs and a PO record. |
| `zone_matrix_delivery__exception_record` | P1 | NOT_CODE | no | contract 8.6: none in first delivery | PO and a FROZEN amendment. |
| `zone_matrix_delivery__real_env_checklist` | P1 | NOT_CODE | yes | `docs/design/ZONE_MATRIX_REAL_ENV_ACCEPTANCE_CHECKLIST_2026_11_26.md` | PO run. |
| `zone_matrix_step_4b2` | P1 | NOT_CODE | yes | commits 85a28224, b24e3910, 9bd3ff31 | PO scale run and live migration check (sub-item). |
| `zone_matrix_step_4b2__scale_run` | P1 | NOT_CODE | yes | run sheet section 3, nothing recorded | PO scale run. |
| `policy_insights_p2` | P2 | BUILT | - | `PolicyUnionCover`, `PolicyPartialShadow`, `PolicyReorder` with `PolicyReorderTest` and `PolicyUnionCoverPanDifferentialTest`; commits fd923900, a9d144ed | Nothing in code. No real-environment review of proposed moves is recorded. |
| `aiview_masked_readonly_admin` | P2 | PARTLY | - | commit 263309586f; `AiviewReadonlyAdminFlagTest` (switch off) | Principal masking on admin reads, seven admin-area grants and the decision record (design is DRAFT). |
| `asa_fortinet_cluster_view` | P2 | PARTLY | - | `AsaFailoverPairView.test.tsx`, `HaPairLine.tsx`; commit 290e23e6 | Age of each member pair claim (no timestamp column); link state and peer role need a command-gate change. |
| `backup_plane_separate_service` | P2 | PARTLY | - | `deploy/ui2/53-backup-deployment.yaml` (own pod) | No own port or artefact volume and no security re-review (separation contract is DRAFT). |
| `module_independence_phase2_steps_5_to_11` | P2 | PARTLY | - | V363; commit f9e6621565; `ui2/worker-change` | Logins for the other pods and steps 7-10 (phase 2 design is DRAFT, per-step authorisation). |
| `module_per_pod_split` | P2 | PARTLY | - | `docs/design/MODULE_POD_RUNTIME_CONTRACT.md`; `deploy/ui2/53-backup-deployment.yaml`, `ModuleRuntimeRepositoryTest` | Discovery and inventory still run in the general worker; each move needs PO authorisation. |
| `path_analysis_phase_b` | P2 | PARTLY | - | `PathEngine.java` (UDP evaluation, single-address NAT chain, return path) | UDP device-validation literals and pool-address chained NAT (architecture is DRAFT). |
| `product_rename_identity` | P2 | PARTLY | - | commits d0134f0c5d, 3621381c9a (display and CLI names) | DNS name, certificate and CMDB entry: operations work with no record. |
| `static_route_add_delete` | P2 | PARTLY | - | commit 4ff5206b; `StaticRouteR0FenceTest` (reads and preview) | The add and delete writes (contract is DRAFT, waits for PO literal sign-off). |
| `tdb_recurring_a546a0df1878` | P2 | PARTLY | - | commit 20c7731257 (timing counters); `docs/design/ROOT_CAUSE_RECURRING_a546a0df1878_2026_12_25.md` | The read deadline is unchanged; counters from a failed run must be read, then the PO approves a timeout. |
| `tdb_recurring_d8bcdbf1af5d` | P2 | PARTLY | - | commit 20c7731257 (timing counters); `PanSetConfigReaderFormatTest` | Same as a546a0df1878: the deadline is unchanged and waits for the counters and a PO approval. |
| `ui2_database_roles_and_data_ownership` | P2 | PARTLY | - | commit 594c811e; `DatabaseRoleGrantMatrixIntegrationTest`; own logins for three pods | Service, policy, backup and worker pods still use the shared database secret. |
| `asa_failover_execution` | P2 | NOT_STARTED | - | only readiness code; `docs/design/FAILOVER_EXECUTION_ASA_CONTRACT_DRAFT_2026_11_18.md` | Waits for review, write-command approval and freeze. |
| `change_ticket_matching` | P2 | NOT_STARTED | - | no ticket-matching code found | Waits for the change system API and fields. |
| `change_tracking__config_section_delta_build` | P2 | NOT_STARTED | - | no section-delta route or tab; `docs/design/CONFIGURATION_CHANGE_TRACKING_CONTRACT_DRAFT_2026_12_01.md` | Waits for the PO freeze. |
| `cyberark_device_credentials` | P2 | NOT_STARTED | - | no CyberArk code | Waits for a contract and CyberArk access. |
| `https_configuration_collect` | P2 | NOT_STARTED | - | only backup, inventory and discovery code (`HttpsVendorExecutor`) | Configuration reads; needs measurement and the command gate. |
| `policy_install_p2_p4` | P2 | NOT_STARTED | - | only install monitoring exists (`PolicyInstallMonitoringServiceTest`) | Verify-only, four-eyes and scheduled install; waits for a constitution amendment, measurements and command approvals. |
| `reports_r2` | P2 | NOT_STARTED | - | `ReportTemplate` has none of RPT-06 to RPT-10 and no schedule; `docs/design/REPORTS_R2_CONTRACT.md` DRAFT | Waits for the PO freeze. |
| `task_executor_automation_module` | P2 | NOT_STARTED | - | no pack or task-run code; `docs/design/TASK_EXECUTOR_AUTOMATION_CONTRACT.md` FROZEN | All slices. |
| `tdb_recurring_a84ea83af236` | P2 | NOT_STARTED | - | `SshExecTransport` still returns one connect-failed code | Splitting the code (PO question open); reachability is the network team. |
| `tdb_recurring_d5322c9e3922` | P2 | NOT_STARTED | - | `CpSystemLogCollectJobExecutor` still returns `READ_SHORT_READ` | Waits for the PO to amend the frozen contract. |
| `analysis_container` | P2 | NOT_CODE | no | `docs/design/ANALYSIS_CONTAINER_DESIGN_2026_11_05.md` DRAFT | Measurement, review and PO go-ahead. |
| `cp_spark_backup_settings_sftp` | P2 | NOT_CODE | yes | commit 688bafe4; `QuantumSparkBackupExecutorTest`; recorded real jobs all failed on a missing credential | PO sets credentials, then a successful measured run. |
| `cve_acceptances_review_2026_12_12` | P2 | NOT_CODE | no | `security/baseline.yaml`; `docs/reviews/CVE_ACCEPTANCES_EXPOSURE_2026_12_24.md` | PO renews or removes the acceptances (overdue). |
| `deploy1_evidence_egress_policy` | P2 | NOT_CODE | no | no egress policy document found | A written policy the PO approves. |
| `fortigate_a0_fg_18_20_defects` | P2 | NOT_CODE | yes | commits b2aec1f5, f5c738d5a0; `FortiGateA0ConformanceTest` has no disabled test | Contract owner: the A0-FG-11 "differing result" clause names no second evaluation. |
| `mc_device_health_read_decision` | P2 | NOT_CODE | yes | `McDeviceHealthInventoryTest`, V271 (built, switched off) | PO literal approval of the read. |
| `nspm_wave1_acceptance` | P2 | NOT_CODE | yes | commits 02329517, 34d03799 | PO acceptance; further levers sit in a DRAFT plan. |
| `platform_backup_step1_host_roll` | P2 | NOT_CODE | yes | commit 3557d70747; `deploy/hosta/nexus-platform-backup.sh` | PO-authorised check of one archive on HOST-A (the notes disagree on whether it was rolled). |
| `policy_gaps_engine_attribution_harness_run` | P2 | NOT_CODE | yes | `scripts/measurement/policy_collection_gaps`; commit 0fd6a834 | PO-approved in-pod run and report review. |
| `support_bundle_collection_s3_s8` | P2 | NOT_CODE | yes | `ui2/service/src/test/java/com/securityexpert/nexus/ui2/service/supportbundle`; `ui2/job-engine` collectors | PO-attended pilot and a real vendor upload. |
| `tdb_recurring_6eae5236ed6e` | P2 | NOT_CODE | yes | option A on main: `PasswordQuestionLoginTest`, `F5LoginQuestionTest` | One PO confirm retry on an affected unit. |
| `ubi_base_glibc_fix_pending` | P2 | NOT_CODE | yes | `ui2/Containerfile` updates the runtime stage | A Red Hat fixed package. |
| `zone_matrix_attention_severity_po` | P2 | NOT_CODE | yes | `attentionRules.ts` marks an engineering default | PO confirms the severity. |
| `zone_matrix_step_7_remaining` | P2 | NOT_CODE | yes | `scripts/measurement/zone_matrix_scale` (not run) | ZM-12 real-environment measurement. |
| `script_run_launcher_stdout_race` | P3 | BUILT | - | commit 9315851d50; `ScriptRunBrokerTest`; `docs/reviews/SCRIPT_RUN_LAUNCHER_RACE_2026_11_22.md` section 8 | Nothing. Measured on Linux, not in production; lines over 4096 bytes can still mix (documented). |
| `device_admin_accounts_and_privileges` | P3 | PARTLY | - | commit 658d11ae53; `AdminAccountExtractor`, `AdminAccountsSection.tsx`, V287 | Whether an account is enabled is not collected. |
| `enterprise_platform_conformance` | P3 | PARTLY | - | `SamlLoginController`; `deploy/ui2/openshift/60-route.yaml` | Build and delivery platform port and the other listed items are parked. |
| `https_inventory_collect_radware` | P3 | PARTLY | - | commits 6ba0904e14, 9f0a52999c; `HttpsVendorExecutorTest` | DefensePro interface, route and policy reads are not gated. |
| `legacy_python_separation` | P3 | PARTLY | - | commits dc57e9f5a1, b99829c535 (steps 1-4) | Steps 5-8 are not approved. |
| `radware_cc_identity_and_defensepro_reads` | P3 | PARTLY | - | `HttpsDeviceClient` peer certificate name; `HttpsVendorExecutorTest` | Controller version and DefensePro reads need a gate document and PO approval. |
| `device_upgrade_dates_vendor_reads` | P3 | NOT_STARTED | - | no upgrade-date read under `ui2` | Waits for PO literal approval per vendor. |
| `fortigate_route_changes_via_fortimanager` | P3 | NOT_STARTED | - | no design under `docs/design` | Waits for a PO decision and a separate design. |
| `policy_ai_review_layer` | P3 | NOT_STARTED | - | no code, design or history note found | Waits for a PO design and contract, including what data may leave. |
| `CP-SHELL-M2-LAB-READ` | P3 | NOT_CODE | yes | `docs/design/CP_REMOTE_SHELL_NORMALIZATION_CONTRACT_2026_11_11.md` (FROZEN) | PO closes it; the frozen contract replaced the read. |
| `aiview_job_transcript_masked_read_decision` | P3 | NOT_CODE | no | `JOB_TRANSCRIPT_READ` excludes aiview by design | PO decision. |
| `asa_mask_token_real_unit_check` | P3 | NOT_CODE | yes | `AsaConfigRelationMaskShapesTest` | Access to a real ASA unit. |
| `corporate_inspection_ca_verify_with_it` | P3 | NOT_CODE | no | `docs/design/HOST_A_REBUILD_RUNBOOK.md` | Corporate IT confirms the CA. |
| `cp_policy_chunked_hits_acceptance` | P3 | NOT_CODE | yes | `CpPolicyParallelCollectionTest`, `PolicyHitCountsTest`; commit 55a6ab2a | PO sign-off of hit values on the real environment. |
| `cp_vsx_config_collected_without_vs_context` | P3 | NOT_CODE | no | `ConfigurationReadPlan.java` | PO decides whether per-virtual-system reads belong in Configuration. |
| `deploy_scan_parallelism` | P3 | NOT_CODE | no | `tools/security/security_manifests.py` unchanged | PO decision. |
| `fmg_link_state_diagnose_nic` | P3 | NOT_CODE | yes | `docs/design/FORTINET_CONTRACT.md`: physical link unsupported | PO accepts the configured-state label or names a source. |
| `full_regression_architecture_test_oom` | P3 | NOT_CODE | yes | heap set in `ui2/architecture-tests/build.gradle.kts` | A green full-regression CI run. |
| `hosta_apparmor_stacked_label_override` | P3 | NOT_CODE | yes | `deploy/hosta/apparmor/cri-containerd.apparmor.d` | The operating system vendor fix. |
| `old_export_copies_disposal` | P3 | NOT_CODE | no | `docs/history/backlog/old_export_copies_disposal.md` | PO confirms the second copy is deleted. |
| `opt_nexus_step_d_delete_old_copies` | P3 | NOT_CODE | no | no record of the deletion | PO approval of the irreversible HOST-A delete. |
| `preview_golden_database_rollout` | P3 | NOT_CODE | yes | `tools/e2e/hosta_preview_golden_refresh.sh`; `docs/operations/PREVIEW_GOLDEN_DATABASE.md` | A successful host refresh and the cron entry. |
| `scks_relations_integration` | P3 | NOT_CODE | no | no match under `ui2`, `tools` or `docs/design` | PO walks through the script and integration. |
| `trivy_cache_pvc_enable_attended` | P3 | NOT_CODE | yes | commits 6fcfa976cd, d765546fa6; `deploy/security/trivy-cache-pvc.yaml` | PO attended apply on HOST-A. |
| `waf_fortiweb_capability_scope_and_measurement` | P3 | NOT_CODE | no | `docs/reference/WAF_FORTIWEB_EXTERNAL_SOURCE_SURVEY_2026_09_15.md` | PO scope decision. |
| `TDB-P4` | P4 | NOT_STARTED | - | `tools/tests/test_faster_ship.py`; `docs/design/ROOT_CAUSE_RECURRING_BUILD_SIGNAL_TEST_2026_12_26.md` | Shell trace in the failing test message (option 1). |
| `NXS-LOCAL-0427` | - | BUILT | - | commits 94e11e87, 012c3cd1, b911aa07; `PolicyInsightsPanTest`, `ZoneMatrixEvaluatorOracleTest`, `ReportsCliParityTest` | Nothing against its title; automated validation only. |

## Can start as a lane today

`PARTLY` and `NOT_STARTED` items that need no decision, no outside input and no draft contract.

1. `rule_recertification_campaigns__rou_ledger_l5_l6_intake` (with `..._l5_s2_collapse_values`): call the existing
   coverage recompute from the day intake and the ledger delete path, and test ROU-L4, L5, L8 and L9 end to end.
2. `rule_recertification_campaigns__rou_ledger_l11_counters` (after 1): produce the two counter-covered day words from
   stored counter samples for Palo Alto, with ROU-L13; Check Point zero counters stay context only.
3. `topology_sources_apic_citrix_f5`: lane 2 of the frozen load balancer hop contract, parsing and storing Citrix
   forwarding modes and route distance and state from the already approved reads. Check the open load balancer lane
   branches first.
4. `asa_fortinet_cluster_view`: store when each member's pair claim was recorded (additive column, number from the
   reservation script) and show its age.
5. `device_admin_accounts_and_privileges`: parse "enabled or not" from the already stored configuration where the
   field's meaning can be cited, otherwise `UNKNOWN`.
6. `task_executor_automation_module` (large): the step-list model, its validation against signed-off gate rows and its
   storage, with no execution. The lane must follow the 2026-09-22 amendment (steps authored in the product) and leave
   the deferred signature mechanism out.
7. `TDB-P4`: add a shell trace and the shell version to the failing signal test's message (test only).

Deliberately not on the list:

- `tdb_recurring_*`: each open one waits for a PO choice, a reading from a live run or an unshipped branch.
- `ui2_database_roles_and_data_ownership`: the next design step changes `deploy/`, so the branch would be held for a
  PO release, and the live role step needs its own approval.
- `log_detection_engine_design_open_questions`: later phases are recorded as following the shadow review.

## Found on the way (reported, not reconciled)

- `security/baseline.yaml` holds 113 acceptances with review date 2026-12-31, 36 with 2026-12-12 and 5 with 2026-12-02
  (older dates also appear). `tools/security/security_summary.py` stops counting a row as an acceptance after its
  review date, so from 2027-01-01 the 113 rows lapse as well.
- `tdb_recurring_204184638631` and `tdb_recurring_4c102c597ebe`: the fix for the blank change summary is not on main.
- `recovery_offhost_key_custody` is still the roadmap "Next" entry although its history note calls it superseded and the
  backlog holds it as deferred.
- The custody design cites a decision record of 2026-11-14 (evening: name, backups, CyberArk, database policy) that is
  not in this checkout.
- `docs/design/POLICY_SCHEDULE_OBJECTS_ASA_FORTIGATE_CONTRACT_2026_11_30.md` is DRAFT, yet part of its build
  (fafb364b4a, 3c6c734013) is on main.
- `platform_backup_step1_host_roll`: one history note says step 1 ran live on 2026-11-16, a later one says it was not
  rolled.
- The zone matrix Evaluate screen still says ASA and FortiGate sources "are not evaluated in this step" and its
  empty-menu text omits FortiGate, although stored ASA and FortiGate policies are now evaluated. Existing screen text was
  not changed here.
