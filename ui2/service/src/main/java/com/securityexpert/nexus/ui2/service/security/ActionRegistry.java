package com.securityexpert.nexus.ui2.service.security;

import com.securityexpert.nexus.ui2.platform.OverwatchEnv;

import java.util.Map;
import java.util.Optional;
import java.util.concurrent.ConcurrentHashMap;

import com.securityexpert.nexus.ui2.platform.RoleToken;

/**
 * {@code E2}'s closed action registry (contract §7). A stand-in for C4's
 * eventual registry, scoped to this movement's own actions only; a real C4
 * registry replaces this class's seeding, not {@link GateChain}'s use of
 * the {@link ActionDescriptor} shape.
 */
public final class ActionRegistry {

    public static final String ROLE_BINDING_CREATE = "role_binding_create";
    public static final String ROLE_BINDING_REVOKE = "role_binding_revoke";
    public static final String SESSION_REVOKE = "session_revoke_by_admin";
    /** A class-1 action reserved for {@code E3NeverReevaluatedInsideE4} (test 12) and for exercise in tests. */
    public static final String RECOVERY_WRITE_EXAMPLE = "recovery_write_example";
    /** B1-4b contract §4: manual device registration, {@code role:onboarding_admin} only (C3 §4.1). */
    public static final String DEVICE_REGISTER = "device_register";
    /**
     * PO 2026-12-16: {@code POST /devices/add-batch} -- many devices in one call, each through the add-single path with a declared
     * name (V401). The route gate: {@code role:security_admin} only (the brief: operator-run batch enrolment, no UI); each device
     * is still audited under {@link #DEVICE_REGISTER} exactly like add-single, whose own grant is unchanged.
     */
    public static final String DEVICE_REGISTER_BATCH = "device_register_batch";
    /** NXS-LOCAL-0327: destructive device removal, {@code role:onboarding_admin} only. */
    public static final String DEVICE_DELETE = "device_delete";
    /**
     * The inventory read ({@code GET /devices}, device and cluster workspaces, lifecycle, configuration reads). Module
     * structure step 2 (OVERWATCH_MODULE_STRUCTURE_CONTRACT.md section 4.4 row 1): explicit roles, no longer open to
     * every session; the compliance and shell reads that shared it are {@link #COMPLIANCE_READ},
     * {@link #COMPLIANCE_EVALUATE} and {@link #ESTATE_SHELL_READ}.
     */
    public static final String DEVICE_READ = "device_read";
    /**
     * Generic Devices (PO record 2026-12-24): ask for one connection check now (TCP and TLS or the SSH identification line;
     * no login, no command). Operators and above; not the replay viewer. The list itself is {@link #DEVICE_READ}.
     */
    public static final String GENERIC_DEVICE_CHECK = "generic_device_check";
    /**
     * PO 2026-12-24: start the confirm or the regular read of a Generic Device by hand; {@code security_admin}, and aiview
     * (PO_DECISION_RECORD_2026_12_25_AIVIEW_STARTS_APPROVED_READS).
     */
    public static final String GENERIC_DEVICE_READ_RUN = "generic_device_read_run";
    /** Start the read of a switch's full configuration text; {@code security_admin} only, never aiview. */
    public static final String GENERIC_DEVICE_CONFIGURATION_READ_RUN = "generic_device_configuration_read_run";
    /** Section 4.4 row 1: the six compliance GET routes (stored evaluation results, read-only). */
    public static final String COMPLIANCE_READ = "compliance_read";
    /** Section 4.4 row 1: {@code POST /compliance/evaluate}, a re-evaluation of stored evidence (no device contact). */
    public static final String COMPLIANCE_EVALUATE = "compliance_evaluate";
    /** Section 4.4 row 1: the shell's estate reads ({@code GET /api/v2/job-window}, {@code GET /api/v2/estate/as-of}). */
    public static final String ESTATE_SHELL_READ = "estate_shell_read";
    /**
     * Section 4.5 item 1: {@code GET /api/v2/targets/summary}, the narrow target-picker projection (no hardware,
     * interface, configuration or advisory payload) for every role entitled to inventory, operations or recovery.
     */
    public static final String TARGET_SUMMARY_READ = "target_summary_read";
    public static final String POLICY_OFFLINE_WRITE = "policy_offline_write";
    /** Firewall and policy labels (PO 2026-12-23): groups, labels, suggestions and approved assignments; aiview masked. */
    public static final String LABEL_READ = "label_read";
    /** Every label write (groups, labels, suggestions, approvals); security_admin, never aiview. */
    public static final String LABEL_WRITE = "label_write";
    /** The access path report (PO 2026-12-23): saved queries, runs and results, for the roles that read policy and path analysis; aiview masked. */
    public static final String ACCESS_PATH_REPORT_READ = "access_path_report_read";
    /** Saving, retiring, running and cancelling an access path query; security_admin and operation_admin, never aiview. */
    public static final String ACCESS_PATH_REPORT_RUN = "access_path_report_run";
    /**
     * Comparing the stored results of a finished Tufin run with our own path engine; contacts neither Tufin nor a device.
     * The roles of {@link #ACCESS_PATH_REPORT_RUN}, and aiview with a masked answer
     * (PO_DECISION_RECORD_2026_12_25_AIVIEW_STARTS_APPROVED_READS).
     */
    public static final String ACCESS_PATH_COMPARISON_RUN = "access_path_comparison_run";
    /** The Tufin connection of the access path report, read and write; security_admin only, never aiview. */
    public static final String ACCESS_PATH_SETTINGS = "access_path_settings";
    /** Sends the one Tufin test request with the stored login (PO 2026-12-23): {@code security_admin} only. */
    public static final String ACCESS_PATH_SETTINGS_TEST = "access_path_settings_test";
    /** The Splunk connection (PO 2026-12-27), read and write; security_admin only, never aiview. */
    public static final String SPLUNK_SETTINGS = "splunk_settings";
    /** Sends the one Splunk test request with the stored token; {@code security_admin} only. */
    public static final String SPLUNK_SETTINGS_TEST = "splunk_settings_test";
    /** The free read-only Splunk search of Reports (PO 2026-12-27); security_admin only, never aiview. */
    public static final String SPLUNK_SEARCH = "splunk_search";
    /** The read-only API accounts, their keys and the product switch (V502), read; security_admin only, never aiview. */
    public static final String API_ACCOUNT_READ = "api_account_read";
    /** Creates, changes, switches and revokes API accounts and keys; security_admin only, never aiview, a machine or an API account. */
    public static final String API_ACCOUNT_WRITE = "api_account_write";
    /** Policy schedules: writes the expiring horizon ({@code PUT /api/v2/policy/schedule-settings}); security_admin, never aiview. The read is {@link #POLICY_READ}. */
    public static final String POLICY_SCHEDULE_SETTINGS_WRITE = "policy_schedule_settings_write";
    /** Home attention thresholds: writes backup too old / license soon / change look-back ({@code PUT /api/v2/overview/attention-settings}); security_admin, never aiview. The read is {@link #SYSTEM_STATUS_READ}. */
    public static final String OVERVIEW_ATTENTION_SETTINGS_WRITE = "overview_attention_settings_write";
    public static final String POLICY_COLLECT = "policy_collect";
    /**
     * Rule changes, part S0 (RULE_CHANGE_JOBS_DESIGN_2026_12_26.md section 3): find the policy of a pasted list of rule UIDs
     * or names in the stored policies. Read-only; security_admin and operation_admin, and aiview with a masked answer. It
     * grants no write: the change itself has no action yet.
     */
    public static final String CHANGE_RULE_LIST_RESOLVE = "change_rule_list_resolve";
    /**
     * Rule change jobs up to the check (RULE_CHANGE_JOBS_CONTRACT_2026_12_26.md section 2): read (aiview masked), prepare
     * (create, change, tick, cancel) and export the checked list. None grants a write to a manager.
     */
    public static final String CHANGE_RULE_JOB_READ = "change_rule_job_read";
    public static final String CHANGE_RULE_JOB_WRITE = "change_rule_job_write";
    public static final String CHANGE_RULE_JOB_EXPORT = "change_rule_job_export";
    /** Approve, decide at a stop and read rule copies (contract sections 2, 5 and 6): security_admin only. */
    public static final String CHANGE_RULE_JOB_APPROVE = "change_rule_job_approve";
    public static final String POLICY_READ = "policy_read";
    /**
     * Policy Change Investigation (POLICY_CHANGE_INVESTIGATION_CONTRACT_2026_12_16.md section 4, FROZEN 2026-12-16; PO PCI-1,
     * PCI-Q1): the run route; security_admin raw, replay_viewer (aiview) masked. Never rides on {@link #POLICY_READ}; every
     * admitted call writes one policy_change_investigation_access_log row (V395) before the first byte.
     */
    public static final String POLICY_CHANGE_INVESTIGATION_READ = "policy_change_investigation_read";
    /** Section 4: the CSV twin of the run; security_admin only (raw projection), never aiview. */
    public static final String POLICY_CHANGE_INVESTIGATION_EXPORT = "policy_change_investigation_export";
    /** Section 4: the candidate administrators of one AMBIGUOUS change; security_admin only, aiview always refused. */
    public static final String POLICY_CHANGE_INVESTIGATION_ACTOR_CANDIDATES = "policy_change_investigation_actor_candidates";
    /**
     * Policy Insights Part R (POLICY_INSIGHTS_ACTIONABLE_DESIGN_2026_12_07.md section 2.7, PO 2026-12-07): save, edit, submit, withdraw
     * and clone a durable change proposal; security_admin and onboarding_admin, never aiview, never the break-glass root identity. A
     * proposal is a ledgered record, never a device command.
     */
    public static final String POLICY_PROPOSAL_WRITE = "policy_proposal_write";
    /**
     * Policy Insights Part R: approve or reject a proposal and the one-click Propose &amp; Approve, pinned to the proposal digest and
     * the rule hashes; security_admin alone (no two-person rule, PO 2026-12-07), never aiview, never the break-glass root identity.
     */
    public static final String POLICY_PROPOSAL_APPROVE = "policy_proposal_approve";
    /**
     * ACI segmentation support step 1 (docs/design/ACI_SEGMENTATION_SUPPORT_DESIGN_2026_11_13.md section 4.8, PO decision
     * record 2026-11-14): read cutover segments and pre-cutover impact assessments; replay_viewer always masked.
     */
    public static final String CUTOVER_ASSESSMENT_READ = "cutover_assessment_read";
    /** Edit segments, upload traffic-log files and run an assessment; security_admin and onboarding_admin, never aiview. */
    public static final String CUTOVER_ASSESSMENT_WRITE = "cutover_assessment_write";
    /**
     * Changes the cutover runtime settings ({@code PUT /api/v2/cutover/settings}: flow retention days and its switch, PO
     * 2026-12-02 configurable-not-constant rule); security_admin only, never onboarding_admin, never aiview. The read is
     * {@link #CUTOVER_ASSESSMENT_READ}.
     */
    public static final String CUTOVER_SETTINGS_WRITE = "cutover_settings_write";
    /**
     * NXS-LOCAL-0160 "Routes": {@code POST /devices/{id}/inventory/collect}
     * -- a class-0-read collection job, but the submission itself is a
     * write (a job row), so it keeps {@code device_register}'s own
     * {@code role:onboarding_admin} gate rather than {@link #DEVICE_READ}'s
     * open one.
     */
    public static final String DEVICE_INVENTORY_COLLECT = "device_inventory_collect";
    public static final String LIFECYCLE_CATALOG_WRITE = "lifecycle_catalog_write";
    /** ZONE_MATRIX_CONTRACT.md section 3.4: zones, names, sizes, versions and diffs without blocks; aiview masked. */
    public static final String ZONE_MATRIX_READ = "zone_matrix_read";
    /** Section 3.4: blocks, address lookup and witness addresses; every view audited; never aiview. */
    public static final String ZONE_MATRIX_ZONES_READ = "zone_matrix_zones_read";
    /** Section 3.4: change the draft (zones, blocks); security_admin and compliance_admin. */
    public static final String ZONE_MATRIX_EDIT = "zone_matrix_edit";
    /** Section 3.4: publish the draft under the four-eyes rule (PO 2026-11-13); security_admin and compliance_admin. */
    public static final String ZONE_MATRIX_PUBLISH = "zone_matrix_publish";
    /** ZONE_MATRIX_CONTRACT.md sections 3.4 and 6.1: set a cell's reference to CONFIRMED; compliance_admin only. */
    public static final String ZONE_MATRIX_REFERENCE_CONFIRM = "zone_matrix_reference_confirm";
    /** ZONE_MATRIX_CONTRACT.md section 3.4: start an on-demand evaluation of stored policies; security_admin and compliance_admin, never aiview. */
    public static final String ZONE_MATRIX_EVALUATE = "zone_matrix_evaluate";
    public static final String FMG_DIAGNOSTIC_READ = "fmg_diagnostic_read";
    public static final String FMG_DIAGNOSTIC_RUN = "fmg_diagnostic_run";
    /** System-log programme phase A (M3/M4): admits one Palo Alto log measurement job per enrolled firewall; administrators only. */
    public static final String SYSTEM_LOG_MEASURE_START = "system_log_measure_start";
    /** System-log programme phase B (DEVICE_SYSTEM_LOG_PHASE_B_CONTRACT.md section 14): admits the incremental collection job; operation_admin and security_admin, window-gated. */
    public static final String SYSTEM_LOG_COLLECT_START = "system_log_collect_start";
    /** System-log programme phase B read side (section 14): sources, chunks, masked line text, gaps, crash files, HCP and Spike Detective data metadata; operator and above, aiview included (always masked). */
    public static final String SYSTEM_LOG_READ = "system_log_read";
    /** Section 13 Q10: the unmasked (redacted-only) line view inside the product; operation_admin and security_admin, audited per view; never aiview. */
    public static final String SYSTEM_LOG_READ_UNMASKED = "system_log_read_unmasked";
    /** Phase B section 14: the system-log collection settings row ({@code GET /api/v2/config/system-logs}); security_admin, never aiview. */
    public static final String SYSTEM_LOG_SETTINGS_READ = "system_log_settings_read";
    /** Phase B section 14: writes the settings row ({@code PUT /api/v2/config/system-logs}); security_admin, never aiview. */
    public static final String SYSTEM_LOG_SETTINGS_WRITE = "system_log_settings_write";
    /** Operations > Change feed: the stale-read window ({@code PUT /api/v2/changes/settings}); security_admin, never aiview. The read is {@code policy_read}, like the feed. */
    public static final String CHANGE_FEED_SETTINGS_WRITE = "change_feed_settings_write";
    /** Log detection engine P1: the engine's switch row ({@code GET /api/v2/config/log-detection}); security_admin, never aiview. */
    public static final String LOG_DETECTION_SETTINGS_READ = "log_detection_settings_read";
    /** Log detection engine P1: writes the switch row ({@code PUT /api/v2/config/log-detection}); security_admin, never aiview. */
    public static final String LOG_DETECTION_SETTINGS_WRITE = "log_detection_settings_write";
    /** Log detection engine P1 (design section 7.3): acknowledges one log finding; operation_admin and security_admin, audited, never aiview. */
    public static final String LOG_FINDING_ACKNOWLEDGE = "log_finding_acknowledge";
    /** The backtest replay of the log detection engine (design 6.2, 6.3): a heavy read that stores nothing; operation_admin and security_admin, never aiview or viewer. */
    public static final String LOG_BACKTEST_READ = "log_backtest_read";
    /** Confirm or reject a proposed Check Point fix rule (ADVISORY_MATCHING_CONTRACT.md A.9): security_admin only. */
    public static final String ADVISORY_FIX_RULE_DECIDE = "advisory_fix_rule_decide";
    /** Log detection engine (design section 7.3): suppresses a finding rule on a list of devices with a reason and an expiry of at most 90 days; security_admin, audited, never aiview. */
    public static final String LOG_FINDING_SUPPRESS = "log_finding_suppress";
    /** Log detection engine (design section 7.3): revokes a suppression with a reason; security_admin, audited, never aiview. */
    public static final String LOG_FINDING_UNSUPPRESS = "log_finding_unsuppress";
    /** Event trigger (PO 2026-12-02 section 2.1): sets the direct syslog receiver's transport and port ({@code PUT /api/v2/event-trigger/receiver}); security_admin, audited, never aiview. */
    public static final String EVENT_TRIGGER_RECEIVER_SET = "event_trigger_receiver_set";
    /** Event trigger: enrolls a Check Point source by its sender address ({@code POST /api/v2/event-trigger/sources}); security_admin, audited, never aiview. */
    public static final String EVENT_TRIGGER_SOURCE_ADD = "event_trigger_source_add";
    /** Event trigger: removes an enrolled source ({@code POST /api/v2/event-trigger/sources/{id}/remove}); security_admin, audited, never aiview. */
    public static final String EVENT_TRIGGER_SOURCE_REMOVE = "event_trigger_source_remove";
    /** Event trigger: switches the kill switch of one level ({@code PUT /api/v2/event-trigger/kill-switch}); security_admin, audited, never aiview. */
    public static final String EVENT_TRIGGER_KILL_SWITCH_SET = "event_trigger_kill_switch_set";
    /** Event trigger (PO rule 2026-12-02): sets how many days the durable syslog events and idle scopes are kept ({@code PUT /api/v2/event-trigger/event-retention}); security_admin, audited, never aiview. */
    public static final String EVENT_TRIGGER_RETENTION_SET = "event_trigger_retention_set";
    /** Event trigger: tightens the receiver's rate caps, never above the shipped values ({@code PUT /api/v2/event-trigger/receiver-limits}); security_admin, audited, never aiview. */
    public static final String EVENT_TRIGGER_RECEIVER_LIMITS_SET = "event_trigger_receiver_limits_set";
    /** Event trigger (PO rule 2026-12-02 01:00): makes the blackout, guard, debounce, cooldown and hourly caps stricter, never above the shipped values ({@code PUT /api/v2/event-trigger/timing}); security_admin, audited, never aiview. */
    public static final String EVENT_TRIGGER_TIMING_SET = "event_trigger_timing_set";
    /** Event trigger (PO rule 2026-12-02 01:00): sets how many days the hourly receiver counters are kept, 14 to 90 ({@code PUT /api/v2/event-trigger/counter-retention}); security_admin, audited, never aiview. */
    public static final String EVENT_TRIGGER_COUNTER_RETENTION_SET = "event_trigger_counter_retention_set";
    /** Event trigger (PO decision record 2026-11-26 Q4, PO rule 2026-12-02 01:00): sets after how many silent days the status shows its informational notice, 1 to 90, and (V386) the relay heartbeat window and the reconnect grace of the source liveness, and (V389) the DEGRADED lookback, 1 to 14 days ({@code PUT /api/v2/event-trigger/silence-days}); security_admin, audited, never aiview. */
    public static final String EVENT_TRIGGER_SILENCE_SET = "event_trigger_silence_set";
    /** Log detection engine (design section 6.2 item 5): draws the stratified review sample of findings; security_admin, audited, never aiview. */
    public static final String LOG_REVIEW_SAMPLE_DRAW = "log_review_sample_draw";
    /** Log detection engine (design section 6.2 item 5): labels one item of a review sample as the caller; operation_admin and security_admin, audited, never aiview. */
    public static final String LOG_REVIEW_SAMPLE_LABEL = "log_review_sample_label";
    /** Administration > SNMP polling ({@code GET /api/v2/config/snmp-polling}); security_admin; aiview masked read-only via UI2_AIVIEW_READONLY_ADMIN. */
    public static final String SNMP_POLLING_SETTINGS_READ = "snmp_polling_settings_read";
    /** Writes SNMP polling settings ({@code PUT /api/v2/config/snmp-polling}); security_admin, never aiview. */
    public static final String SNMP_POLLING_SETTINGS_WRITE = "snmp_polling_settings_write";
    /** The configurable local-account password policy ({@code GET /api/v2/config/local-password-policy}); security_admin, never aiview. */
    public static final String LOCAL_PASSWORD_POLICY_READ = "local_password_policy_read";
    /** Writes the local password policy ({@code PUT /api/v2/config/local-password-policy}); security_admin, never aiview. */
    public static final String LOCAL_PASSWORD_POLICY_WRITE = "local_password_policy_write";
    /** The local-account scope ({@code GET /api/v2/config/local-auth-mode}, migration plan Step 3); security_admin, never aiview. */
    public static final String LOCAL_AUTH_MODE_READ = "local_auth_mode_read";
    /** Switches the local-account scope ({@code PUT /api/v2/config/local-auth-mode}); security_admin, never aiview. */
    public static final String LOCAL_AUTH_MODE_WRITE = "local_auth_mode_write";
    /**
     * V203 (PO 2026-11-10): the per-family scheduled-job switches, {@code GET /api/v2/config/scheduled-jobs}; every signed-in
     * role reads them (aiview masked: the actor becomes a user token, the reason is withheld).
     */
    public static final String SCHEDULED_JOBS_READ = "scheduled_jobs_read";
    /**
     * OPERATIONS_POLICY_INSTALL_P1_MONITORING_CONTRACT_2026_11_18.md (FROZEN): P1 read-only monitoring status
     * ({@code GET /api/v2/operations/policy-install/status}); open to any authenticated session, masked for aiview.
     */
    public static final String POLICY_INSTALL_READ = "policy_install_read";
    /**
     * OPERATIONS_STATIC_ROUTE_R0_READ_COMMANDS_2026_11_18.md (APPROVED): CLASS_0 read-only static-route preview
     * ({@code POST /api/v2/operations/static-route/preview}); operation_admin, security_admin, and aiview (masked).
     */
    public static final String STATIC_ROUTE_PREVIEW = "static_route_preview";
    /**
     * OPERATIONS_STATIC_ROUTE_R0_READ_COMMANDS_2026_11_18.md (APPROVED): read static-route preview results
     * ({@code GET /api/v2/operations/static-route/preview} and {@code GET /api/v2/operations/static-route/preview/*});
     * open to authenticated operator/viewer/admin/aiview sessions (masked for aiview).
     */
    public static final String STATIC_ROUTE_READ = "static_route_read";
    /**
     * V203: switches one family on or off ({@code PUT /api/v2/config/scheduled-jobs/{family}}) with a mandatory reason and,
     * inside business hours, the acknowledgement; operation_admin and security_admin, never aiview.
     */
    public static final String SCHEDULED_JOBS_SET = "scheduled_jobs_set";
    /** NXS-LOCAL-0165 "Routes": {@code POST /devices/{id}/configuration/collect} -- same gate as {@link #DEVICE_INVENTORY_COLLECT}. */
    public static final String DEVICE_CONFIGURATION_COLLECT = "device_configuration_collect";
    /** NXS-LOCAL-0165 "Routes": {@code GET /devices/{id}/configuration/text} -- the sanitized Check Point view; a gated read, {@code role:onboarding_admin} only (it names section/entry structure of a device's own configuration). */
    public static final String DEVICE_CONFIGURATION_TEXT_READ = "device_configuration_text_read";
    /** NXS-LOCAL-0165: {@code GET /notifications} -- any authenticated session, like {@link #DEVICE_READ}. */
    public static final String NOTIFICATIONS_READ = "notifications_read";
    public static final String NOTIFICATIONS_MARK_READ = "notifications_mark_read";
    /** 13G LIA-5: local identity administration, {@code role:security_admin} only. */
    public static final String LOCAL_IDENTITY_CREATE = "local_identity_create";
    public static final String LOCAL_IDENTITY_LIST = "local_identity_list";
    public static final String LOCAL_IDENTITY_SET_PASSWORD = "local_identity_set_password";
    public static final String LOCAL_IDENTITY_DISABLE = "local_identity_disable";
    public static final String LOCAL_IDENTITY_ENABLE = "local_identity_enable";
    /** 2026-09-14 PO decision record CS-1..CS-5: credential store administration, {@code role:security_admin} only. */
    public static final String CREDENTIAL_CREATE = "credential_create";
    public static final String CREDENTIAL_LIST = "credential_list";
    public static final String CREDENTIAL_REPLACE_SECRET = "credential_replace_secret";
    public static final String CREDENTIAL_DELETE = "credential_delete";
    /** 14F section 3: {@code POST /discovery/runs} -- a write action, {@code role:onboarding_admin} only (same gate as {@link #DEVICE_REGISTER}). */
    public static final String DISCOVERY_SSH_TRUST_ENROLL = "discovery_ssh_trust_enroll";
    public static final String DISCOVERY_SSH_TRUST_RE_ENROLL = "discovery_ssh_trust_re_enroll";
    public static final String DISCOVERY_PAN_TRUST_ENROLL = "discovery_pan_trust_enroll";
    public static final String DISCOVERY_PAN_TRUST_RE_ENROLL = "discovery_pan_trust_re_enroll";
    public static final String DISCOVERY_RUN_START = "discovery_run_start";
    /** 14F section 3: {@code GET /discovery/runs/{run_id}} -- any authenticated session, like {@link #DEVICE_READ}. */
    public static final String DISCOVERY_RUN_READ = "discovery_run_read";
    /** 14F section 2: {@code POST /discovery/runs/{run_id}/import} -- a write action, {@code role:onboarding_admin} only. */
    public static final String DISCOVERY_RUN_IMPORT = "discovery_run_import";
    /** Marks a device a management server lists, but neXus does not enrol, as "not an issue here" (V58, audited). */
    public static final String DISCOVERY_ACKNOWLEDGE = "discovery_acknowledge";
    /**
     * NXS-LOCAL-0175: {@code POST /devices/{id}/backup/collect} -- 14H
     * BK-12: {@code role:backup_admin} plus a reason of at least eight
     * characters (length validated in {@code
     * service.device.backup.BackupCollectService}), manual only, one
     * pilot device only (BK-1). This action ADMITS a job (creates a
     * {@code REQUESTED} row); the worker executes the class-1 write
     * asynchronously off this request's own path, exactly as every other
     * job-admission route in this registry does for its own capability.
     * {@code consoleSubmittable = true} here reflects BK-12's own
     * role+reason+single-pilot-device gate as this movement's explicit,
     * scoped authorization for the admission -- flagged for Product Owner
     * review at the merge gate alongside {@code AGENTS.md}'s "Network
     * action taxonomy" prose ("class 1 controlled recovery writes...
     * are never console-submittable"): this is the first action in the
     * repository to test that rule against a real, frozen, PO-authorized
     * exception rather than {@link #RECOVERY_WRITE_EXAMPLE}'s own
     * deliberately unconditional-refusal demonstration.
     */
    public static final String DEVICE_BACKUP_COLLECT = "device_backup_collect";
    /** NXS-LOCAL-0175: {@code GET /devices/{id}/backups} and {@code GET /backups} -- posture only (BK-14: never a path, never bytes), open to any authenticated session like {@link #DEVICE_READ}. */
    public static final String DEVICE_BACKUP_READ = "device_backup_read";
    public static final String DEVICE_BACKUP_TARGET_SET = "device_backup_target_set";
    /**
     * PO decision record 2026-09-22 (backup HTTP download with RBAC):
     * {@code POST /backups/{artefactId}/download} -- {@code role:backup_admin},
     * a reason of at least eight characters, and an audit row written before
     * the first byte leaves the service.
     */
    public static final String DEVICE_BACKUP_RETRIEVE = "device_backup_retrieve";
    /** V44: {@code PUT /api/v2/backups/policies} -- schedule and retention, {@code role:backup_admin}, audited. */
    public static final String DEVICE_BACKUP_POLICY_SET = "device_backup_policy_set";
    /** V225: {@code PUT /api/v2/backups/store-quotas/{store}} -- one store's byte quota, {@code role:backup_admin}, audited. */
    public static final String BACKUP_STORE_QUOTA_SET = "backup_store_quota_set";
    /** The Backups "major configuration changes" window in days ({@code PUT /api/v2/backups/deviations/settings}); security_admin, never aiview. The read is {@code device_backup_read}. */
    public static final String BACKUP_DEVIATION_SETTINGS_WRITE = "backup_deviation_settings_write";
    /** V70: {@code POST /backups/{artefactId}/delete} -- a backup whose device no longer exists, {@code role:backup_admin}, a reason, audited. */
    public static final String DEVICE_BACKUP_ORPHAN_DELETE = "device_backup_orphan_delete";
    /** V44: {@code PUT /devices/{id}/backup-baseline} -- {@code role:backup_admin}, audited. */
    public static final String DEVICE_BACKUP_BASELINE_SET = "device_backup_baseline_set";
    /**
     * V180 / PO decision 2026-10-30 (docs/design/BACKUP_SIZE_ANOMALY_RETENTION.md): accept a device's new backup size,
     * which resolves its open size anomaly and releases the last-good pin; mandatory reason; security_admin only, audited.
     */
    public static final String BACKUP_SIZE_ANOMALY_ACCEPT = "backup_size_anomaly_accept";

    /**
     * WORKER.md (movement NXS-LOCAL-0174): {@code GET /project-plan} -- any
     * authenticated session, like {@link #DEVICE_READ} (PO-NAV-5:
     * administration-only once real directory-backed authorization exists;
     * not simulated now).
     */
    public static final String PROJECT_PLAN_READ = "project_plan_read";

    public static final String RBAC_ROLE_READ = "rbac_role_read";
    public static final String RBAC_ROLE_WRITE = "rbac_role_write";
    public static final String LDAP_CONFIG_READ = "ldap_config_read";
    public static final String LDAP_CONFIG_WRITE = "ldap_config_write";
    /** The SAML (ADFS) settings ({@code GET /api/v2/config/saml}, migration plan Step 4); security_admin, never aiview. */
    public static final String SAML_CONFIG_READ = "saml_config_read";
    /** Saves the SAML settings and the group mapping ({@code PUT /api/v2/config/saml}); security_admin, never aiview. */
    public static final String SAML_CONFIG_WRITE = "saml_config_write";
    /** Administration › Notifications (syslog, SMTP relay), 2026-09-22. */
    public static final String SSH_TRUST_READ = "ssh_trust_read";
    public static final String SSH_TRUST_MANAGE = "ssh_trust_manage";
    public static final String NOTIFICATION_CONFIG_READ = "notification_config_read";
    public static final String NOTIFICATION_CONFIG_WRITE = "notification_config_write";
    /** Administration › System: pods and storage use, read-only, 2026-09-22. */
    public static final String SYSTEM_STATUS_READ = "system_status_read";
    public static final String SECURITY_SCAN_SUMMARY_READ = "security_scan_summary_read";
    public static final String AUDIT_LOG_READ = "audit_log_read";
    public static final String JOB_CANCEL = "job_cancel";
    /** V458: pause and resume the reads of a manager; security_admin or operation_admin, never aiview. */
    public static final String MANAGER_READS_WRITE = "manager_reads_write";
    /** C2 section 3.5: record the human reconciliation of an OUTCOME_UNKNOWN job; backup_admin or stronger (security_admin). */
    public static final String JOB_RECONCILE = "job_reconcile_record";
    public static final String JOB_LOG_READ = "job_log_read";
    public static final String JOB_TRANSCRIPT_READ = "job_transcript_read";
    /** The live view of a job: the transcript's roles, plus aiview, which gets every line masked. */
    public static final String JOB_LIVE_READ = "job_live_read";
    /** Search includes setting values, so it has the same gate as the configuration text read. */
    public static final String GLOBAL_SEARCH_READ = "global_search_read";
    public static final String CP_FAILOVER_APPROVE = "cp_failover_approve";
    public static final String CP_READINESS_START = "cp_readiness_start";
    public static final String CP_FAILOVER_START = "cp_failover_start";
    public static final String CP_FAILOVER_READ = "cp_failover_read";
    /**
     * PO decision 2026-10-20 (docs/design/PO_DECISION_RECORD_2026_10_20_FAILOVER_PILOT_P0.md item 1): release a
     * failover incident and its unresolved sends, with a mandatory reason; security_admin only, never aiview.
     */
    public static final String CP_FAILOVER_INCIDENT_RELEASE = "cp_failover_incident_release";
    /**
     * FAILOVER_EXECUTION_FORTIGATE_CONTRACT_2026_12_02.md §2 (FROZEN, PO 2026-12-02): turn the FortiGate failover execution
     * switch on or off, with a reason; security_admin only, audited.
     */
    public static final String FGT_FAILOVER_EXECUTION_SWITCH = "fgt_failover_execution_switch";
    /**
     * CP_FAILOVER_MEMBER_RECOVERY_CONTRACT.md (RATIFIED 2026-10-20) §5.1/§6.4: resume the return step of a stopped
     * failover run and its second approval. security_admin alone; operation_admin with a second, distinct
     * administrator's approval (enforced by the service); never operator, viewer or aiview.
     */
    public static final String CP_FAILOVER_RESUME_RETURN = "cp_failover_resume_return";
    /**
     * PO_DECISION_RECORD_2026_10_24_PAN_CONFIG_SYNC.md (RATIFIED): sync the running configuration from the active Palo
     * Alto member to the passive while readiness check 4 is FAIL. security_admin or operation_admin; never operator,
     * viewer or aiview (the service also refuses a replay viewer holding an admin role).
     */
    public static final String PAN_FAILOVER_CONFIG_SYNC = "pan_failover_config_sync";

    /**
     * PO decision record 2026-10-15 §6 (PacketBreaker ported into neXus): create a case, upload captures, request an
     * analysis and delete one's own case -- operator-level roles and above. Raw packet details and capture download
     * are {@link #PACKET_ANALYSIS_RAW_VIEW} (security_admin by default). {@link #PACKET_ANALYSIS_READ} lists cases and
     * reads results.
     *
     * <p>PO decision 2026-10-18: the replay viewer (aiview) also holds {@link #PACKET_ANALYSIS_RUN}, so the orchestrator
     * can run a first analysis itself, and {@link #PACKET_ANALYSIS_READ}; never {@link #PACKET_ANALYSIS_RAW_VIEW}. It
     * always receives the masked projection and may change only cases it created (the controller enforces both).</p>
     */
    public static final String PACKET_ANALYSIS_RUN = "packet_analysis_run";
    public static final String PACKET_ANALYSIS_RAW_VIEW = "packet_analysis_raw_view";
    public static final String PACKET_ANALYSIS_READ = "packet_analysis_read";
    public static final java.util.Set<String> PACKET_ANALYSIS_RUN_ROLES =
            java.util.Set.of(RoleToken.OPERATOR, RoleToken.OPERATION_ADMIN, RoleToken.SECURITY_ADMIN, RoleToken.REPLAY_VIEWER);
    public static final java.util.Set<String> PACKET_ANALYSIS_RAW_ROLES = java.util.Set.of(RoleToken.SECURITY_ADMIN);

    /**
     * Data Sanitizer (docs/design/DATA_SANITIZER_CONTRACT.md §2 "Who"): sanitize a file -- operator, operation_admin,
     * security_admin. Revert a returned file -- security_admin, and the user who ran the sanitize job: the action admits
     * the run roles and the service restricts a non-security_admin's revert to the vaults of that actor's own jobs.
     * The replay viewer (aiview) holds neither.
     */
    public static final String DATA_SANITIZE_RUN = "data_sanitize_run";
    public static final String DATA_SANITIZE_REVERT = "data_sanitize_revert";
    /** What this session may do on the Data Sanitizer screen (permissions and limits only, no data): every role. */
    public static final String DATA_SANITIZE_INFO = "data_sanitize_info";
    public static final java.util.Set<String> DATA_SANITIZE_RUN_ROLES =
            java.util.Set.of(RoleToken.OPERATOR, RoleToken.OPERATION_ADMIN, RoleToken.SECURITY_ADMIN);
    public static final java.util.Set<String> DATA_SANITIZE_REVERT_ANY_JOB_ROLES = java.util.Set.of(RoleToken.SECURITY_ADMIN);

    /**
     * PO decision record 2026-11-03 D-8 (path analysis Phase A, stage A3): {@code GET /api/v2/topology} and its
     * override list. Same gate as the inventory read ({@link #DEVICE_READ}, any authenticated session): roles that see
     * inventory raw see the topology raw, and the replay viewer (aiview) always receives the masked projection; the
     * override note never reaches aiview.
     */
    public static final String TOPOLOGY_READ = "topology_read";
    /** D-8: create or revoke a topology link override; {@code role:security_admin} only, never aiview (the controller
     * also refuses a replay viewer holding an admin role). */
    public static final String TOPOLOGY_OVERRIDE_WRITE = "topology_override_write";
    /** D-8: synchronous, bounded rebuild of the in-memory topology from stored inventory (no device contact);
     * {@code role:security_admin} only, never aiview even with an admin role. */
    public static final String TOPOLOGY_REBUILD = "topology_rebuild";
    /**
     * D-8 (path analysis stage A5a): {@code POST /api/v2/path-analysis/query}, a read-only computation over the held
     * topology and stored policy. Same gate as the inventory read ({@link #DEVICE_READ}): roles that see inventory raw
     * see the path result raw; the replay viewer (aiview) may query with masked values only (D-3) and always receives
     * the masked projection. A read-only POST, so an aiview machine session may send it.
     */
    public static final String PATH_ANALYSIS_READ = "path_analysis_read";
    /**
     * PATH_ANALYSIS_DESIGN.md §7 A6 (PATH_ANALYSIS_A6_COMMAND_PROPOSAL.md rows 2-5, RATIFIED 2026-11-04):
     * {@code POST /api/v2/path-analysis/validate} admits CLASS_0 vendor-matcher reads for the hops of a path the server
     * has just computed, and {@code GET /api/v2/path-analysis/validate/{id}} reads the MATCH / MISMATCH / NOT_EVALUABLE
     * outcome. security_admin and operation_admin; the replay viewer (aiview) under the CLASS_0 diagnostic allowance (PO
     * decision 2026-10-04, as {@link #FMG_DIAGNOSTIC_RUN}): masked input only, never a raw value. A read-only POST, so an
     * aiview machine session may send it.
     */
    public static final String PATH_ANALYSIS_VALIDATE = "path_analysis_validate";

    /**
     * Reports R1 (docs/design/REPORTS_R1_CONTRACT.md, FROZEN 2026-11-05, with its amendment A1). Reports touch no
     * device, so these actions carry no {@code ActionClass} label: they are console-submittable role gates like the
     * Packet Analysis read and raw-view actions. {@link #REPORT_READ} (catalogue, on-screen preview, history) and
     * {@link #REPORT_GENERATE} (create and download a report file): required role operator, alternatives as
     * {@link #PACKET_ANALYSIS_READ} -- operation_admin, security_admin and the replay viewer (aiview), whose projection
     * is always masked. Both also need the read action of each underlying domain a report uses
     * ({@code ReportTemplate#domainReadActions}); the report service checks that, since one route serves every template.
     *
     * <p>{@link #REPORT_RAW_VIEW}: a RAW (unmasked) report, mirroring {@link #PACKET_ANALYSIS_RAW_VIEW}. It is never a
     * route action of its own; the report controller evaluates its roles as the projection gate, and never grants it to
     * a replay viewer even when that session also holds an admin role. R1 holders: security_admin. The contract also
     * admits roles that already hold a raw view of the underlying data; no R1 domain (compliance, backups, failover
     * readiness) has a named raw-view action today, so none is added.</p>
     */
    public static final String REPORT_READ = "report_read";
    public static final String REPORT_GENERATE = "report_generate";
    public static final String REPORT_RAW_VIEW = "report_raw_view";
    /** Reports R1 A3 (amendment 2026-12-05): writes the report retention days ({@code PUT /api/v2/reports/settings}); security_admin, audited, never aiview. */
    public static final String REPORT_SETTINGS_WRITE = "report_settings_write";
    /**
     * The alternatives to the required operator role. Module structure step 2 (contract section 4.4): every built-in role
     * reads and generates reports; the catalogue, preview, generation and history are filtered to the templates whose
     * domain reads the caller holds ({@code ReportTemplate#domainReadActions}), and {@link #REPORT_RAW_VIEW} stays
     * security_admin only.
     */
    public static final java.util.Set<String> REPORT_USER_ROLES = java.util.Set.of(RoleToken.OPERATION_ADMIN,
            RoleToken.SECURITY_ADMIN, RoleToken.REPLAY_VIEWER, RoleToken.VIEWER, RoleToken.ONBOARDING_ADMIN,
            RoleToken.BACKUP_ADMIN, RoleToken.COMPLIANCE_ADMIN, RoleToken.POLICY_ENGINEER);
    public static final java.util.Set<String> REPORT_RAW_ROLES = java.util.Set.of(RoleToken.SECURITY_ADMIN);

    /**
     * Support bundle collection (docs/design/SUPPORT_BUNDLE_COLLECTION_DESIGN_2026_11_14.md, FROZEN 2026-11-15; PO Q6:
     * request and download are security_admin only). The read returns metadata (opaque ids, pseudonym, kinds, states,
     * sizes, digest prefix, expiry) and is open to the viewer roles and the replay viewer, whose responses omit the
     * actor, reason and case reference. No write, retrieve or delete action ever includes the replay viewer.
     */
    public static final String SUPPORT_BUNDLE_READ = "support_bundle_read";
    public static final String SUPPORT_BUNDLE_REQUEST = "support_bundle_request";
    public static final String SUPPORT_BUNDLE_CANCEL = "support_bundle_cancel";
    public static final String SUPPORT_BUNDLE_RETRIEVE = "support_bundle_retrieve";
    public static final String SUPPORT_BUNDLE_DELETE = "support_bundle_delete";
    /** PO 2026-11-16: the admin-confirmed removal of a leftover work directory, by the approved C20 literal only. */
    public static final String SUPPORT_BUNDLE_CLEANUP_WORKDIR = "support_bundle_cleanup_workdir";
    /** PO 2026-11-15/16 (Q8, Q9): vendor upload, no four-eyes; the same security_admin may request, download and upload. */
    public static final String SUPPORT_BUNDLE_UPLOAD = "support_bundle_upload";

    /**
     * Script Execution slice 1 (docs/design/SCRIPT_EXECUTION_CONTRACT.md section 3.6; PO decision 2026-11-18):
     * read is open to everyone with {@link #JOB_LOG_READ} (any authenticated session; aiview masked, never script body);
     * create, new version, settings edit and enable/disable require {@code role:security_admin}, never aiview.
     */
    public static final String SCRIPT_READ = "script_read";
    public static final String SCRIPT_WRITE = "script_write";
    /**
     * Script Execution slice 2 (SCRIPT_EXECUTION_CONTRACT.md section 3.6), tightened by PO 2026-12-15 (Mythos M-01): run now
     * requires the selectively granted {@code role:script_executor} or {@code role:security_admin}; {@code role:operator} and
     * {@code role:operation_admin} alone no longer suffice. Never aiview. A scheduled run is held to the same rule at
     * dispatch for the actor who set the schedule ({@code ScriptRunDispatchService}).
     */
    public static final String SCRIPT_RUN = "script_run";
    /**
     * Script Execution output download (Amendment 2026-11-18 (b) item 11): operator or above, audited per download.
     * The action id written to the audit row is {@code script_output_download}.
     */
    public static final String SCRIPT_OUTPUT_READ = "script_output_read";

    /** V462 rule change settings (contract sections 3 and 8); the masked persona has none of these. */
    public static final String RULE_CHANGE_SETTINGS_READ = "rule_change_settings_read";
    public static final String RULE_CHANGE_SWITCH_ON = "rule_change_switch_on";
    public static final String RULE_CHANGE_SWITCH_OFF = "rule_change_switch_off";
    public static final String RULE_CHANGE_PERMISSION_WRITE = "rule_change_permission_write";
    public static final String RULE_CHANGE_CERTIFICATE_ACCEPT = "rule_change_certificate_accept";

    public static final String HTTPS_CERTIFICATE_ACCEPT = "https_certificate_accept";
    public static final String HTTPS_CERTIFICATE_STRICT = "https_certificate_strict";

    private final Map<String, ActionDescriptor> actions = new ConcurrentHashMap<>();

    /** Env switch (default off): grants the masked read-only administration reads below to aiview (replay_viewer). */
    public static final String AIVIEW_READONLY_ADMIN_ENV = "UI2_AIVIEW_READONLY_ADMIN";

    /**
     * Slice 1 of the aiview masked read-only administrator (design AIVIEW_MASKED_READONLY_ADMIN_DRAFT_2026_11_20.md):
     * the only read actions the switch widens. Every one returns a masked settings projection with
     * {@code can_write=false} for aiview; no write, raw, export or download action is ever in this set.
     */
    public static final java.util.Set<String> AIVIEW_READONLY_ADMIN_READS = java.util.Set.of(
            SYSTEM_LOG_SETTINGS_READ, LOCAL_PASSWORD_POLICY_READ, LOCAL_AUTH_MODE_READ, SNMP_POLLING_SETTINGS_READ);

    /** Every built-in role (contract section 4.4: "all 9 authenticated roles"). */
    public static final java.util.Set<String> ALL_ROLES = java.util.Set.of(RoleToken.values());

    /**
     * Section 4.4 row 1 (Option N2): the inventory read roles of {@link #DEVICE_READ} and {@link #COMPLIANCE_READ};
     * operation_admin and operator read only, without any enrollment, collection or evaluation write.
     */
    public static final java.util.Set<String> INVENTORY_READ_ROLES = java.util.Set.of(RoleToken.SECURITY_ADMIN,
            RoleToken.ONBOARDING_ADMIN, RoleToken.COMPLIANCE_ADMIN, RoleToken.OPERATION_ADMIN, RoleToken.OPERATOR,
            RoleToken.VIEWER, RoleToken.REPLAY_VIEWER);

    /**
     * Option P1 (contract section 4.4): the policy writes role:onboarding_admin held now belong to role:policy_engineer.
     * The controllers that answer {@code canManage}/{@code canCollect} read these same sets, so the gate and the screen
     * never disagree.
     */
    public static final java.util.Set<String> POLICY_OFFLINE_WRITE_ROLES = java.util.Set.of(RoleToken.SECURITY_ADMIN,
            RoleToken.POLICY_ENGINEER);
    public static final java.util.Set<String> POLICY_COLLECT_ROLES = java.util.Set.of(RoleToken.SECURITY_ADMIN,
            RoleToken.POLICY_ENGINEER, RoleToken.REPLAY_VIEWER);
    public static final java.util.Set<String> CUTOVER_ASSESSMENT_WRITE_ROLES = java.util.Set.of(RoleToken.SECURITY_ADMIN,
            RoleToken.POLICY_ENGINEER);

    /** Section 4.4 rows 4-6: topology, path query and policy-install status reads. */
    public static final java.util.Set<String> POLICY_READ_ROLES = java.util.Set.of(RoleToken.SECURITY_ADMIN,
            RoleToken.POLICY_ENGINEER, RoleToken.COMPLIANCE_ADMIN, RoleToken.VIEWER, RoleToken.REPLAY_VIEWER);

    /** Section 4.4 rows 8-9: the Operations diagnostic and script metadata reads. */
    public static final java.util.Set<String> OPERATIONS_READ_ROLES = java.util.Set.of(RoleToken.SECURITY_ADMIN,
            RoleToken.OPERATION_ADMIN, RoleToken.OPERATOR, RoleToken.VIEWER, RoleToken.REPLAY_VIEWER);

    private static ActionDescriptor explicit(String actionId, java.util.Set<String> roles) {
        // security_admin is the required token of every widened read it holds; the rest are alternatives. A role set
        // without security_admin (none today) would take its first token in RoleToken order.
        String required = roles.contains(RoleToken.SECURITY_ADMIN) ? RoleToken.SECURITY_ADMIN
                : java.util.Arrays.stream(RoleToken.values()).filter(roles::contains).findFirst().orElseThrow();
        java.util.Set<String> alternatives = new java.util.HashSet<>(roles);
        alternatives.remove(required);
        return new ActionDescriptor(actionId, true, Optional.of(required), alternatives);
    }

    private static java.util.Set<String> roles(String... tokens) {
        return java.util.Set.of(tokens);
    }

    public ActionRegistry() {
        this("true".equalsIgnoreCase(OverwatchEnv.getOrDefault(AIVIEW_READONLY_ADMIN_ENV, "false").strip()));
    }

    public ActionRegistry(boolean aiviewReadonlyAdmin) {
        seedActions();
        if (aiviewReadonlyAdmin) {
            for (String id : AIVIEW_READONLY_ADMIN_READS) {
                ActionDescriptor d = actions.get(id);
                java.util.Set<String> alt = new java.util.HashSet<>(d.alternativeRoleTokens());
                alt.add(RoleToken.REPLAY_VIEWER);
                register(new ActionDescriptor(d.actionId(), d.consoleSubmittable(), d.requiredRoleToken(), alt));
            }
        }
    }

    private void seedActions() {
        // Option P1 (contract section 4.4): role:policy_engineer takes every policy grant role:onboarding_admin held.
        register(explicit(POLICY_OFFLINE_WRITE, POLICY_OFFLINE_WRITE_ROLES));
        register(new ActionDescriptor(POLICY_SCHEDULE_SETTINGS_WRITE, true, Optional.of(RoleToken.SECURITY_ADMIN)));
        // Whoever reads devices or policies reads their labels.
        var labelReaders = new java.util.HashSet<>(INVENTORY_READ_ROLES);
        labelReaders.addAll(POLICY_READ_ROLES);
        register(explicit(LABEL_READ, labelReaders));
        register(new ActionDescriptor(LABEL_WRITE, true, Optional.of(RoleToken.SECURITY_ADMIN)));
        register(explicit(ACCESS_PATH_REPORT_READ, POLICY_READ_ROLES));
        register(new ActionDescriptor(ACCESS_PATH_REPORT_RUN, true, Optional.of(RoleToken.SECURITY_ADMIN),
                java.util.Set.of(RoleToken.OPERATION_ADMIN)));
        register(new ActionDescriptor(ACCESS_PATH_COMPARISON_RUN, true, Optional.of(RoleToken.SECURITY_ADMIN),
                java.util.Set.of(RoleToken.OPERATION_ADMIN, RoleToken.REPLAY_VIEWER)));
        register(new ActionDescriptor(CHANGE_RULE_LIST_RESOLVE, true, Optional.of(RoleToken.SECURITY_ADMIN),
                java.util.Set.of(RoleToken.OPERATION_ADMIN, RoleToken.REPLAY_VIEWER)));
        register(new ActionDescriptor(CHANGE_RULE_JOB_READ, true, Optional.of(RoleToken.SECURITY_ADMIN),
                java.util.Set.of(RoleToken.OPERATION_ADMIN, RoleToken.REPLAY_VIEWER)));
        register(new ActionDescriptor(CHANGE_RULE_JOB_WRITE, true, Optional.of(RoleToken.SECURITY_ADMIN),
                java.util.Set.of(RoleToken.OPERATION_ADMIN)));
        register(new ActionDescriptor(CHANGE_RULE_JOB_APPROVE, true, Optional.of(RoleToken.SECURITY_ADMIN)));
        register(new ActionDescriptor(CHANGE_RULE_JOB_EXPORT, true, Optional.of(RoleToken.SECURITY_ADMIN),
                java.util.Set.of(RoleToken.OPERATION_ADMIN)));
        register(new ActionDescriptor(ACCESS_PATH_SETTINGS, true, Optional.of(RoleToken.SECURITY_ADMIN)));
        register(new ActionDescriptor(ACCESS_PATH_SETTINGS_TEST, true, Optional.of(RoleToken.SECURITY_ADMIN)));
        register(new ActionDescriptor(SPLUNK_SETTINGS, true, Optional.of(RoleToken.SECURITY_ADMIN)));
        register(new ActionDescriptor(SPLUNK_SETTINGS_TEST, true, Optional.of(RoleToken.SECURITY_ADMIN)));
        register(new ActionDescriptor(SPLUNK_SEARCH, true, Optional.of(RoleToken.SECURITY_ADMIN)));
        register(new ActionDescriptor(API_ACCOUNT_READ, true, Optional.of(RoleToken.SECURITY_ADMIN)));
        register(new ActionDescriptor(API_ACCOUNT_WRITE, true, Optional.of(RoleToken.SECURITY_ADMIN)));
        register(new ActionDescriptor(OVERVIEW_ATTENTION_SETTINGS_WRITE, true, Optional.of(RoleToken.SECURITY_ADMIN)));
        register(new ActionDescriptor(LIFECYCLE_CATALOG_WRITE, true, Optional.of(RoleToken.SECURITY_ADMIN)));
        register(new ActionDescriptor(ZONE_MATRIX_READ, true, Optional.of(RoleToken.SECURITY_ADMIN),
                java.util.Set.of(RoleToken.COMPLIANCE_ADMIN, RoleToken.POLICY_ENGINEER, RoleToken.VIEWER, RoleToken.REPLAY_VIEWER)));
        register(new ActionDescriptor(ZONE_MATRIX_ZONES_READ, true, Optional.of(RoleToken.SECURITY_ADMIN),
                java.util.Set.of(RoleToken.COMPLIANCE_ADMIN, RoleToken.POLICY_ENGINEER)));
        register(new ActionDescriptor(ZONE_MATRIX_EDIT, true, Optional.of(RoleToken.SECURITY_ADMIN),
                java.util.Set.of(RoleToken.COMPLIANCE_ADMIN, RoleToken.POLICY_ENGINEER)));
        register(new ActionDescriptor(ZONE_MATRIX_PUBLISH, true, Optional.of(RoleToken.SECURITY_ADMIN),
                java.util.Set.of(RoleToken.COMPLIANCE_ADMIN)));
        register(new ActionDescriptor(ZONE_MATRIX_REFERENCE_CONFIRM, true, Optional.of(RoleToken.COMPLIANCE_ADMIN)));
        register(new ActionDescriptor(ZONE_MATRIX_EVALUATE, true, Optional.of(RoleToken.SECURITY_ADMIN),
                java.util.Set.of(RoleToken.COMPLIANCE_ADMIN, RoleToken.POLICY_ENGINEER)));
        register(explicit(POLICY_COLLECT, POLICY_COLLECT_ROLES));
        // Section 4.4 matrix: compliance_admin and viewer read policy read-only.
        register(explicit(POLICY_READ, POLICY_READ_ROLES));
        // Policy Change Investigation (PO PCI-1 and PCI-Q1, 2026-12-16): security_admin only, plus aiview on the masked run route.
        register(new ActionDescriptor(POLICY_CHANGE_INVESTIGATION_READ, true, Optional.of(RoleToken.SECURITY_ADMIN),
                java.util.Set.of(RoleToken.REPLAY_VIEWER)));
        register(new ActionDescriptor(POLICY_CHANGE_INVESTIGATION_EXPORT, true, Optional.of(RoleToken.SECURITY_ADMIN)));
        register(new ActionDescriptor(POLICY_CHANGE_INVESTIGATION_ACTOR_CANDIDATES, true, Optional.of(RoleToken.SECURITY_ADMIN)));
        register(new ActionDescriptor(POLICY_PROPOSAL_WRITE, true, Optional.of(RoleToken.SECURITY_ADMIN),
                java.util.Set.of(RoleToken.ONBOARDING_ADMIN)));
        register(new ActionDescriptor(POLICY_PROPOSAL_APPROVE, true, Optional.of(RoleToken.SECURITY_ADMIN)));
        register(new ActionDescriptor(CUTOVER_ASSESSMENT_READ, true, Optional.of(RoleToken.SECURITY_ADMIN),
                java.util.Set.of(RoleToken.COMPLIANCE_ADMIN, RoleToken.POLICY_ENGINEER, RoleToken.VIEWER, RoleToken.REPLAY_VIEWER)));
        register(explicit(CUTOVER_ASSESSMENT_WRITE, CUTOVER_ASSESSMENT_WRITE_ROLES));
        register(new ActionDescriptor(CUTOVER_SETTINGS_WRITE, true, Optional.of(RoleToken.SECURITY_ADMIN)));
        register(new ActionDescriptor(DATA_SANITIZE_RUN, true, Optional.of(RoleToken.OPERATOR),
                java.util.Set.of(RoleToken.OPERATION_ADMIN, RoleToken.SECURITY_ADMIN)));
        register(new ActionDescriptor(DATA_SANITIZE_REVERT, true, Optional.of(RoleToken.SECURITY_ADMIN),
                java.util.Set.of(RoleToken.OPERATOR, RoleToken.OPERATION_ADMIN)));
        register(new ActionDescriptor(DATA_SANITIZE_INFO, true, Optional.of(RoleToken.SECURITY_ADMIN),
                java.util.Set.of(RoleToken.VIEWER, RoleToken.OPERATOR, RoleToken.ONBOARDING_ADMIN, RoleToken.BACKUP_ADMIN,
                        RoleToken.COMPLIANCE_ADMIN, RoleToken.OPERATION_ADMIN, RoleToken.REPLAY_VIEWER)));
        register(new ActionDescriptor(RULE_CHANGE_SETTINGS_READ, true, Optional.of(RoleToken.SECURITY_ADMIN),
                java.util.Set.of(RoleToken.OPERATION_ADMIN)));
        register(new ActionDescriptor(RULE_CHANGE_SWITCH_ON, true, Optional.of(RoleToken.SECURITY_ADMIN)));
        register(new ActionDescriptor(RULE_CHANGE_SWITCH_OFF, true, Optional.of(RoleToken.SECURITY_ADMIN),
                java.util.Set.of(RoleToken.OPERATION_ADMIN)));
        register(new ActionDescriptor(RULE_CHANGE_PERMISSION_WRITE, true, Optional.of(RoleToken.SECURITY_ADMIN)));
        register(new ActionDescriptor(RULE_CHANGE_CERTIFICATE_ACCEPT, true, Optional.of(RoleToken.SECURITY_ADMIN)));
        register(new ActionDescriptor(HTTPS_CERTIFICATE_ACCEPT, true, Optional.of(RoleToken.SECURITY_ADMIN)));
        register(new ActionDescriptor(HTTPS_CERTIFICATE_STRICT, true, Optional.of(RoleToken.SECURITY_ADMIN)));
        register(new ActionDescriptor(ROLE_BINDING_CREATE, true, Optional.of(RoleToken.SECURITY_ADMIN)));
        register(new ActionDescriptor(ROLE_BINDING_REVOKE, true, Optional.of(RoleToken.SECURITY_ADMIN)));
        register(new ActionDescriptor(SESSION_REVOKE, true, Optional.of(RoleToken.SECURITY_ADMIN)));
        // role:onboarding_admin only -- role:viewer/operator get DENIED or
        // AUTHZ_NOT_EVALUATED (test 2); role:security_admin has no binding
        // for this exact token either, so it is refused the same way,
        // never granted by "admin" adjacency (test 3, C3 §4.1 separation
        // of duties).
        register(new ActionDescriptor(DEVICE_REGISTER, true, Optional.of(RoleToken.ONBOARDING_ADMIN)));
        register(new ActionDescriptor(DEVICE_REGISTER_BATCH, true, Optional.of(RoleToken.SECURITY_ADMIN)));
        register(new ActionDescriptor(DEVICE_DELETE, true, Optional.of(RoleToken.ONBOARDING_ADMIN)));
        // Module structure step 2 (contract section 4.4 row 1, Option N2): the open device_read is split into explicit
        // role-mapped actions; operation_admin and operator read inventory and compliance without any write.
        register(explicit(DEVICE_READ, INVENTORY_READ_ROLES));
        register(new ActionDescriptor(MANAGER_READS_WRITE, true, Optional.of(RoleToken.SECURITY_ADMIN),
                java.util.Set.of(RoleToken.OPERATION_ADMIN)));
        register(new ActionDescriptor(GENERIC_DEVICE_CHECK, true, Optional.of(RoleToken.OPERATOR),
                java.util.Set.of(RoleToken.OPERATION_ADMIN, RoleToken.SECURITY_ADMIN)));
        register(new ActionDescriptor(GENERIC_DEVICE_READ_RUN, true, Optional.of(RoleToken.SECURITY_ADMIN),
                java.util.Set.of(RoleToken.REPLAY_VIEWER)));
        register(new ActionDescriptor(GENERIC_DEVICE_CONFIGURATION_READ_RUN, true, Optional.of(RoleToken.SECURITY_ADMIN)));
        register(explicit(COMPLIANCE_READ, INVENTORY_READ_ROLES));
        register(explicit(COMPLIANCE_EVALUATE, roles(RoleToken.SECURITY_ADMIN, RoleToken.COMPLIANCE_ADMIN, RoleToken.REPLAY_VIEWER)));
        register(explicit(ESTATE_SHELL_READ, ALL_ROLES));
        // Section 4.5 item 1: every role entitled to inventory, operations or recovery (all but policy_engineer).
        register(explicit(TARGET_SUMMARY_READ, roles(RoleToken.SECURITY_ADMIN, RoleToken.ONBOARDING_ADMIN,
                RoleToken.COMPLIANCE_ADMIN, RoleToken.OPERATION_ADMIN, RoleToken.OPERATOR, RoleToken.VIEWER,
                RoleToken.BACKUP_ADMIN, RoleToken.REPLAY_VIEWER)));
        // PO 2026-11-05 evening (PO_DECISION_RECORD_2026_11_05_EVENING_BATCH.md item 5): aiview (replay_viewer) may start
        // the read-only inventory collection itself, as it may start a policy collection (POLICY_COLLECT above).
        register(new ActionDescriptor(DEVICE_INVENTORY_COLLECT, true, Optional.of(RoleToken.ONBOARDING_ADMIN),
                java.util.Set.of(RoleToken.REPLAY_VIEWER)));
        // Section 4.4 row 8: the diagnostic reads; aiview gets the masked projection.
        register(explicit(FMG_DIAGNOSTIC_READ, OPERATIONS_READ_ROLES));
        register(new ActionDescriptor(FMG_DIAGNOSTIC_RUN, true, Optional.of(RoleToken.SECURITY_ADMIN),
                java.util.Set.of(RoleToken.REPLAY_VIEWER)));
        // A read-only diagnostic measurement: aiview may start it, like CLASS_0 diagnostic reads (PO 2026-10-04).
        register(new ActionDescriptor(SYSTEM_LOG_MEASURE_START, true, Optional.of(RoleToken.SECURITY_ADMIN),
                java.util.Set.of(RoleToken.REPLAY_VIEWER)));
        register(new ActionDescriptor(SYSTEM_LOG_COLLECT_START, true, Optional.of(RoleToken.OPERATION_ADMIN),
                java.util.Set.of(RoleToken.SECURITY_ADMIN)));
        register(new ActionDescriptor(SYSTEM_LOG_READ, true, Optional.of(RoleToken.OPERATOR),
                java.util.Set.of(RoleToken.OPERATION_ADMIN, RoleToken.SECURITY_ADMIN, RoleToken.REPLAY_VIEWER)));
        register(new ActionDescriptor(SYSTEM_LOG_READ_UNMASKED, true, Optional.of(RoleToken.OPERATION_ADMIN),
                java.util.Set.of(RoleToken.SECURITY_ADMIN)));
        // Settings read and write are security_admin only (contract section 14), like the notification settings.
        register(new ActionDescriptor(LOG_DETECTION_SETTINGS_READ, true, Optional.of(RoleToken.SECURITY_ADMIN)));
        register(new ActionDescriptor(LOG_DETECTION_SETTINGS_WRITE, true, Optional.of(RoleToken.SECURITY_ADMIN)));
        register(new ActionDescriptor(LOG_FINDING_ACKNOWLEDGE, true, Optional.of(RoleToken.OPERATION_ADMIN),
                java.util.Set.of(RoleToken.SECURITY_ADMIN)));
        register(new ActionDescriptor(LOG_BACKTEST_READ, true, Optional.of(RoleToken.OPERATION_ADMIN),
                java.util.Set.of(RoleToken.SECURITY_ADMIN)));
        register(new ActionDescriptor(ADVISORY_FIX_RULE_DECIDE, true, Optional.of(RoleToken.SECURITY_ADMIN)));
        register(new ActionDescriptor(LOG_FINDING_SUPPRESS, true, Optional.of(RoleToken.SECURITY_ADMIN)));
        register(new ActionDescriptor(LOG_FINDING_UNSUPPRESS, true, Optional.of(RoleToken.SECURITY_ADMIN)));
        register(new ActionDescriptor(EVENT_TRIGGER_RECEIVER_SET, true, Optional.of(RoleToken.SECURITY_ADMIN)));
        register(new ActionDescriptor(EVENT_TRIGGER_RETENTION_SET, true, Optional.of(RoleToken.SECURITY_ADMIN)));
        register(new ActionDescriptor(EVENT_TRIGGER_SOURCE_ADD, true, Optional.of(RoleToken.SECURITY_ADMIN)));
        register(new ActionDescriptor(EVENT_TRIGGER_SOURCE_REMOVE, true, Optional.of(RoleToken.SECURITY_ADMIN)));
        register(new ActionDescriptor(EVENT_TRIGGER_KILL_SWITCH_SET, true, Optional.of(RoleToken.SECURITY_ADMIN)));
        register(new ActionDescriptor(EVENT_TRIGGER_RECEIVER_LIMITS_SET, true, Optional.of(RoleToken.SECURITY_ADMIN)));
        register(new ActionDescriptor(EVENT_TRIGGER_TIMING_SET, true, Optional.of(RoleToken.SECURITY_ADMIN)));
        register(new ActionDescriptor(EVENT_TRIGGER_COUNTER_RETENTION_SET, true, Optional.of(RoleToken.SECURITY_ADMIN)));
        register(new ActionDescriptor(EVENT_TRIGGER_SILENCE_SET, true, Optional.of(RoleToken.SECURITY_ADMIN)));
        register(new ActionDescriptor(LOG_REVIEW_SAMPLE_DRAW, true, Optional.of(RoleToken.SECURITY_ADMIN)));
        register(new ActionDescriptor(LOG_REVIEW_SAMPLE_LABEL, true, Optional.of(RoleToken.OPERATION_ADMIN),
                java.util.Set.of(RoleToken.SECURITY_ADMIN)));
        register(new ActionDescriptor(CHANGE_FEED_SETTINGS_WRITE, true, Optional.of(RoleToken.SECURITY_ADMIN)));
        register(new ActionDescriptor(SYSTEM_LOG_SETTINGS_READ, true, Optional.of(RoleToken.SECURITY_ADMIN)));
        register(new ActionDescriptor(SYSTEM_LOG_SETTINGS_WRITE, true, Optional.of(RoleToken.SECURITY_ADMIN)));
        // SNMP polling settings (SNMP_DEVICE_METRICS_DESIGN_2026_11_24.md section 11): security_admin, like the credentials.
        register(new ActionDescriptor(SNMP_POLLING_SETTINGS_READ, true, Optional.of(RoleToken.SECURITY_ADMIN)));
        register(new ActionDescriptor(SNMP_POLLING_SETTINGS_WRITE, true, Optional.of(RoleToken.SECURITY_ADMIN)));
        register(new ActionDescriptor(LOCAL_PASSWORD_POLICY_READ, true, Optional.of(RoleToken.SECURITY_ADMIN)));
        register(new ActionDescriptor(LOCAL_PASSWORD_POLICY_WRITE, true, Optional.of(RoleToken.SECURITY_ADMIN)));
        register(new ActionDescriptor(LOCAL_AUTH_MODE_READ, true, Optional.of(RoleToken.SECURITY_ADMIN)));
        register(new ActionDescriptor(LOCAL_AUTH_MODE_WRITE, true, Optional.of(RoleToken.SECURITY_ADMIN)));
        // V203: reading the schedule switches is open to every signed-in session; changing one is for the two administrator
        // roles that already own the job windows' manual bypass (PO decision 2026-10-20). The controller refuses aiview.
        // Section 4.4 row 12: every built-in role reads the schedule switches (read-only).
        register(explicit(SCHEDULED_JOBS_READ, ALL_ROLES));
        register(explicit(POLICY_INSTALL_READ, POLICY_READ_ROLES));
        register(new ActionDescriptor(STATIC_ROUTE_PREVIEW, true, Optional.of(RoleToken.OPERATION_ADMIN),
                java.util.Set.of(RoleToken.SECURITY_ADMIN, RoleToken.REPLAY_VIEWER)));
        register(new ActionDescriptor(STATIC_ROUTE_READ, true, Optional.of(RoleToken.OPERATOR),
                java.util.Set.of(RoleToken.OPERATION_ADMIN, RoleToken.SECURITY_ADMIN, RoleToken.VIEWER, RoleToken.REPLAY_VIEWER)));
        register(new ActionDescriptor(SCHEDULED_JOBS_SET, true, Optional.of(RoleToken.OPERATION_ADMIN),
                java.util.Set.of(RoleToken.SECURITY_ADMIN)));
        // PO 2026-11-11 (PO_DECISION_RECORD_2026_11_11_AIVIEW_CONFIGURATION_AND_DISCOVERY.md): aiview (replay_viewer) may
        // start the configuration collection too, like the inventory collection above. The configuration text read
        // below stays onboarding_admin only.
        register(new ActionDescriptor(DEVICE_CONFIGURATION_COLLECT, true, Optional.of(RoleToken.ONBOARDING_ADMIN),
                java.util.Set.of(RoleToken.REPLAY_VIEWER)));
        register(new ActionDescriptor(DEVICE_CONFIGURATION_TEXT_READ, true, Optional.of(RoleToken.ONBOARDING_ADMIN)));
        register(explicit(NOTIFICATIONS_READ, ALL_ROLES));
        // Marking the in-product feed read is an audited write: the two administrators, never aiview (like the finding
        // acknowledgement). The read state is one per installation (the table has no user column).
        register(new ActionDescriptor(NOTIFICATIONS_MARK_READ, true, Optional.of(RoleToken.OPERATION_ADMIN),
                java.util.Set.of(RoleToken.SECURITY_ADMIN)));
        // 13G LIA-5: every local identity administration operation requires
        // role:security_admin, through this same E4 evaluation -- no second
        // authorization check exists.
        register(new ActionDescriptor(LOCAL_IDENTITY_CREATE, true, Optional.of(RoleToken.SECURITY_ADMIN)));
        register(new ActionDescriptor(LOCAL_IDENTITY_LIST, true, Optional.of(RoleToken.SECURITY_ADMIN)));
        register(new ActionDescriptor(LOCAL_IDENTITY_SET_PASSWORD, true, Optional.of(RoleToken.SECURITY_ADMIN)));
        register(new ActionDescriptor(LOCAL_IDENTITY_DISABLE, true, Optional.of(RoleToken.SECURITY_ADMIN)));
        register(new ActionDescriptor(LOCAL_IDENTITY_ENABLE, true, Optional.of(RoleToken.SECURITY_ADMIN)));
        // 2026-09-14 CS-1..CS-5: every credential store operation requires
        // role:security_admin, through this same E4 evaluation -- no second
        // authorization check exists.
        register(new ActionDescriptor(CREDENTIAL_CREATE, true, Optional.of(RoleToken.SECURITY_ADMIN)));
        register(new ActionDescriptor(CREDENTIAL_LIST, true, Optional.of(RoleToken.SECURITY_ADMIN)));
        register(new ActionDescriptor(CREDENTIAL_REPLACE_SECRET, true, Optional.of(RoleToken.SECURITY_ADMIN)));
        register(new ActionDescriptor(CREDENTIAL_DELETE, true, Optional.of(RoleToken.SECURITY_ADMIN)));
        // 14F section 3: the discovery routes gate exactly like the manual
        // single-device add routes -- write actions require
        // role:onboarding_admin, the read is open to any authenticated
        // session, through this same E4 evaluation.
        register(new ActionDescriptor(DISCOVERY_SSH_TRUST_ENROLL, true, Optional.of(RoleToken.SECURITY_ADMIN)));
        register(new ActionDescriptor(DISCOVERY_SSH_TRUST_RE_ENROLL, true, Optional.of(RoleToken.SECURITY_ADMIN)));
        register(new ActionDescriptor(DISCOVERY_PAN_TRUST_ENROLL, true, Optional.of(RoleToken.SECURITY_ADMIN)));
        register(new ActionDescriptor(DISCOVERY_PAN_TRUST_RE_ENROLL, true, Optional.of(RoleToken.SECURITY_ADMIN)));
        // PO 2026-11-11: aiview may start a discovery run; the run read reaches it as status and counts only
        // (DiscoveryController). Import and every other discovery write stay onboarding_admin.
        register(new ActionDescriptor(DISCOVERY_RUN_START, true, Optional.of(RoleToken.ONBOARDING_ADMIN),
                java.util.Set.of(RoleToken.REPLAY_VIEWER)));
        // Section 4.4 row 2: aiview reads a run as status and counts only (DiscoveryController).
        register(explicit(DISCOVERY_RUN_READ, roles(RoleToken.SECURITY_ADMIN, RoleToken.ONBOARDING_ADMIN,
                RoleToken.VIEWER, RoleToken.REPLAY_VIEWER)));
        register(new ActionDescriptor(DISCOVERY_RUN_IMPORT, true, Optional.of(RoleToken.ONBOARDING_ADMIN)));
        register(new ActionDescriptor(DISCOVERY_ACKNOWLEDGE, true, Optional.of(RoleToken.ONBOARDING_ADMIN)));
        // 14H BK-12: role:backup_admin plus a reason (length-checked in
        // BackupCollectService, not here -- E4 only evaluates the role).
        register(new ActionDescriptor(DEVICE_BACKUP_COLLECT, true, Optional.of(RoleToken.BACKUP_ADMIN)));
        // Section 4.4 row 7: posture, entries and deviation metadata only, never archive bytes.
        register(explicit(DEVICE_BACKUP_READ, roles(RoleToken.SECURITY_ADMIN, RoleToken.BACKUP_ADMIN, RoleToken.VIEWER,
                RoleToken.REPLAY_VIEWER)));
        register(new ActionDescriptor(DEVICE_BACKUP_TARGET_SET, true, Optional.of(RoleToken.BACKUP_ADMIN)));
        register(new ActionDescriptor(DEVICE_BACKUP_RETRIEVE, true, Optional.of(RoleToken.BACKUP_ADMIN)));
        register(new ActionDescriptor(DEVICE_BACKUP_POLICY_SET, true, Optional.of(RoleToken.BACKUP_ADMIN)));
        register(new ActionDescriptor(BACKUP_STORE_QUOTA_SET, true, Optional.of(RoleToken.BACKUP_ADMIN)));
        register(new ActionDescriptor(DEVICE_BACKUP_ORPHAN_DELETE, true, Optional.of(RoleToken.BACKUP_ADMIN)));
        register(new ActionDescriptor(DEVICE_BACKUP_BASELINE_SET, true, Optional.of(RoleToken.BACKUP_ADMIN)));
        register(new ActionDescriptor(BACKUP_SIZE_ANOMALY_ACCEPT, true, Optional.of(RoleToken.SECURITY_ADMIN)));
        // Section 4.4 row 14 (Option E1, UD-6): the delivery plan is an engineering surface, aiview only.
        register(new ActionDescriptor(PROJECT_PLAN_READ, true, Optional.of(RoleToken.REPLAY_VIEWER)));
        register(new ActionDescriptor(BACKUP_DEVIATION_SETTINGS_WRITE, true, Optional.of(RoleToken.SECURITY_ADMIN)));
        register(new ActionDescriptor(RBAC_ROLE_READ, true, Optional.of(RoleToken.SECURITY_ADMIN)));
        register(new ActionDescriptor(RBAC_ROLE_WRITE, true, Optional.of(RoleToken.SECURITY_ADMIN)));
        register(new ActionDescriptor(LDAP_CONFIG_READ, true, Optional.of(RoleToken.SECURITY_ADMIN)));
        register(new ActionDescriptor(LDAP_CONFIG_WRITE, true, Optional.of(RoleToken.SECURITY_ADMIN)));
        register(new ActionDescriptor(SAML_CONFIG_READ, true, Optional.of(RoleToken.SECURITY_ADMIN)));
        register(new ActionDescriptor(SAML_CONFIG_WRITE, true, Optional.of(RoleToken.SECURITY_ADMIN)));
        // Section 4.4 row 3: the SSH trust list and host-key banner; aiview masked.
        register(explicit(SSH_TRUST_READ, roles(RoleToken.SECURITY_ADMIN, RoleToken.ONBOARDING_ADMIN,
                RoleToken.OPERATION_ADMIN, RoleToken.OPERATOR, RoleToken.VIEWER, RoleToken.REPLAY_VIEWER)));
        register(new ActionDescriptor(SSH_TRUST_MANAGE, true, Optional.of(RoleToken.SECURITY_ADMIN)));
        register(new ActionDescriptor(NOTIFICATION_CONFIG_READ, true, Optional.of(RoleToken.SECURITY_ADMIN)));
        register(new ActionDescriptor(NOTIFICATION_CONFIG_WRITE, true, Optional.of(RoleToken.SECURITY_ADMIN)));
        register(explicit(SYSTEM_STATUS_READ, ALL_ROLES));
        // Latest daily scan: rule ids and paths of HIGH/MEDIUM findings, no device data. Section 4.4 (Option E1, UD-6):
        // an engineering surface, aiview (replay_viewer) only, through the masking advice.
        register(new ActionDescriptor(SECURITY_SCAN_SUMMARY_READ, true, Optional.of(RoleToken.REPLAY_VIEWER)));
        register(new ActionDescriptor(AUDIT_LOG_READ, true, Optional.of(RoleToken.SECURITY_ADMIN)));
        register(new ActionDescriptor(JOB_CANCEL, true, Optional.of(RoleToken.SECURITY_ADMIN)));
        register(new ActionDescriptor(JOB_RECONCILE, true, Optional.of(RoleToken.SECURITY_ADMIN),
                java.util.Set.of(RoleToken.BACKUP_ADMIN)));
        // Section 4.4 row 10: every role; JobLogController filters the rows to the caller's entitled job families.
        register(explicit(JOB_LOG_READ, ALL_ROLES));
        register(new ActionDescriptor(JOB_TRANSCRIPT_READ, true, Optional.of(RoleToken.SECURITY_ADMIN),
                java.util.Set.of(RoleToken.BACKUP_ADMIN)));
        register(new ActionDescriptor(JOB_LIVE_READ, true, Optional.of(RoleToken.SECURITY_ADMIN),
                java.util.Set.of(RoleToken.BACKUP_ADMIN, RoleToken.REPLAY_VIEWER)));
        // Section 4.4: every role; GlobalSearchController drops the slices of modules the caller is not entitled to.
        register(explicit(GLOBAL_SEARCH_READ, ALL_ROLES));
        register(new ActionDescriptor(CP_FAILOVER_APPROVE, true, Optional.of(RoleToken.SECURITY_ADMIN),
                java.util.Set.of(RoleToken.OPERATION_ADMIN)));
        register(new ActionDescriptor(CP_FAILOVER_START, true, Optional.of(RoleToken.OPERATION_ADMIN),
                java.util.Set.of(RoleToken.SECURITY_ADMIN)));
        register(new ActionDescriptor(CP_FAILOVER_INCIDENT_RELEASE, true, Optional.of(RoleToken.SECURITY_ADMIN)));
        register(new ActionDescriptor(FGT_FAILOVER_EXECUTION_SWITCH, true, Optional.of(RoleToken.SECURITY_ADMIN)));
        register(new ActionDescriptor(CP_FAILOVER_RESUME_RETURN, true, Optional.of(RoleToken.SECURITY_ADMIN),
                java.util.Set.of(RoleToken.OPERATION_ADMIN)));
        register(new ActionDescriptor(PAN_FAILOVER_CONFIG_SYNC, true, Optional.of(RoleToken.SECURITY_ADMIN),
                java.util.Set.of(RoleToken.OPERATION_ADMIN)));
        register(new ActionDescriptor(CP_READINESS_START, true, Optional.of(RoleToken.OPERATOR),
                java.util.Set.of(RoleToken.SECURITY_ADMIN, RoleToken.OPERATION_ADMIN, RoleToken.REPLAY_VIEWER)));
        // Viewers see failover units, windows and runs (read-only); approving and starting stay with their roles.
        register(new ActionDescriptor(CP_FAILOVER_READ, true, Optional.of(RoleToken.OPERATOR),
                java.util.Set.of(RoleToken.SECURITY_ADMIN, RoleToken.OPERATION_ADMIN, RoleToken.VIEWER, RoleToken.REPLAY_VIEWER)));
        // aiview may run Packet Analysis on uploaded captures (PO 2026-10-18); the view stays masked, no raw view.
        register(new ActionDescriptor(PACKET_ANALYSIS_RUN, true, Optional.of(RoleToken.OPERATOR),
                java.util.Set.of(RoleToken.OPERATION_ADMIN, RoleToken.SECURITY_ADMIN, RoleToken.REPLAY_VIEWER)));
        register(new ActionDescriptor(PACKET_ANALYSIS_RAW_VIEW, true, Optional.of(RoleToken.SECURITY_ADMIN)));
        register(new ActionDescriptor(PACKET_ANALYSIS_READ, true, Optional.of(RoleToken.OPERATOR),
                java.util.Set.of(RoleToken.OPERATION_ADMIN, RoleToken.SECURITY_ADMIN, RoleToken.REPLAY_VIEWER)));
        // D-8: the topology read follows the inventory read; override writes and rebuilds are security_admin only.
        register(explicit(TOPOLOGY_READ, POLICY_READ_ROLES));
        register(new ActionDescriptor(TOPOLOGY_OVERRIDE_WRITE, true, Optional.of(RoleToken.SECURITY_ADMIN)));
        register(new ActionDescriptor(TOPOLOGY_REBUILD, true, Optional.of(RoleToken.SECURITY_ADMIN)));
        // D-8 (A5a): the path query follows the inventory read, like the topology read.
        register(explicit(PATH_ANALYSIS_READ, POLICY_READ_ROLES));
        // A6: CLASS_0 vendor matchers on PO-chosen samples; aiview per the 2026-10-04 CLASS_0 diagnostic allowance.
        // Section 4.4 matrix: operation_admin holds no policy action (policy NONE), so the validate moves to policy_engineer.
        register(new ActionDescriptor(PATH_ANALYSIS_VALIDATE, true, Optional.of(RoleToken.SECURITY_ADMIN),
                java.util.Set.of(RoleToken.POLICY_ENGINEER, RoleToken.REPLAY_VIEWER)));
        // Reports R1: read and generate for every role (aiview masked); RAW is class 1, evaluated by the controller.
        register(new ActionDescriptor(REPORT_READ, true, Optional.of(RoleToken.OPERATOR), REPORT_USER_ROLES));
        register(new ActionDescriptor(REPORT_GENERATE, true, Optional.of(RoleToken.OPERATOR), REPORT_USER_ROLES));
        register(new ActionDescriptor(REPORT_RAW_VIEW, false, Optional.of(RoleToken.SECURITY_ADMIN)));
        register(new ActionDescriptor(REPORT_SETTINGS_WRITE, true, Optional.of(RoleToken.SECURITY_ADMIN)));
        // Support bundles: read for every role (aiview masked); request, cancel, retrieve, delete security_admin only.
        register(new ActionDescriptor(SUPPORT_BUNDLE_READ, true, Optional.of(RoleToken.OPERATOR),
                java.util.Set.of(RoleToken.OPERATION_ADMIN, RoleToken.SECURITY_ADMIN, RoleToken.VIEWER, RoleToken.REPLAY_VIEWER)));
        register(new ActionDescriptor(SUPPORT_BUNDLE_REQUEST, true, Optional.of(RoleToken.SECURITY_ADMIN)));
        register(new ActionDescriptor(SUPPORT_BUNDLE_CANCEL, true, Optional.of(RoleToken.SECURITY_ADMIN)));
        register(new ActionDescriptor(SUPPORT_BUNDLE_RETRIEVE, true, Optional.of(RoleToken.SECURITY_ADMIN)));
        register(new ActionDescriptor(SUPPORT_BUNDLE_DELETE, true, Optional.of(RoleToken.SECURITY_ADMIN)));
        register(new ActionDescriptor(SUPPORT_BUNDLE_CLEANUP_WORKDIR, true, Optional.of(RoleToken.SECURITY_ADMIN)));
        register(new ActionDescriptor(SUPPORT_BUNDLE_UPLOAD, true, Optional.of(RoleToken.SECURITY_ADMIN)));
        // Script Execution slice 1 & 2 (SCRIPT_EXECUTION_CONTRACT.md section 3.6): read follows job_log_read; writes are security_admin; run is script_executor or security_admin (PO 2026-12-15).
        register(explicit(SCRIPT_READ, OPERATIONS_READ_ROLES));
        register(new ActionDescriptor(SCRIPT_WRITE, true, Optional.of(RoleToken.SECURITY_ADMIN)));
        register(new ActionDescriptor(SCRIPT_RUN, true, Optional.of(RoleToken.SCRIPT_EXECUTOR),
                java.util.Set.of(RoleToken.SECURITY_ADMIN)));
        register(new ActionDescriptor(SCRIPT_OUTPUT_READ, true, Optional.of(RoleToken.OPERATOR),
                java.util.Set.of(RoleToken.OPERATION_ADMIN, RoleToken.SECURITY_ADMIN)));
        // Class 1: never console-submittable, refused by E3 unconditionally,
        // regardless of role -- exists so E3's unconditional refusal and
        // E3-never-reevaluated-inside-E4 (test 12) are both testable without
        // a real capability registry.
        register(new ActionDescriptor(RECOVERY_WRITE_EXAMPLE, false, Optional.of(RoleToken.BACKUP_ADMIN)));
    }

    public void register(ActionDescriptor descriptor) {
        actions.put(descriptor.actionId(), descriptor);
    }

    public Optional<ActionDescriptor> find(String actionId) {
        return Optional.ofNullable(actions.get(actionId));
    }
}
