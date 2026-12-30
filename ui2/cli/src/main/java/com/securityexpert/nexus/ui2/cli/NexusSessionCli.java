package com.securityexpert.nexus.ui2.cli;

import com.securityexpert.nexus.ui2.platform.OverwatchEnv;

import java.io.IOException;
import java.io.InputStream;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.attribute.PosixFilePermissions;
import java.time.Duration;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * The session-authenticated half of the CLI (backlog
 * {@code cli_parity_for_every_ui_action}, Product Owner P1 2026-09-22: "the
 * product must not be UI-bound; every button has a CLI counterpart").
 *
 * <p>{@code login} takes the password from {@code NEXUS_CLI_PASSWORD} or the
 * console, never from an argument, and stores the session cookie and CSRF
 * token in {@code $NEXUS_CLI_HOME/session.json} (default
 * {@code ~/.nexus-cli}, mode 0600). Every other command is the same HTTP
 * call the screen makes, through the same route map and role gates -- the
 * CLI has no side door. {@code api} is the general form; the named commands
 * are the screen's buttons spelled out.</p>
 */
final class NexusSessionCli {

    static {
        allowOriginHeader();
    }

    static void allowOriginHeader() {
        String prop = System.getProperty("jdk.httpclient.allowRestrictedHeaders", "");
        if (!prop.toLowerCase(java.util.Locale.ROOT).contains("origin")) {
            System.setProperty("jdk.httpclient.allowRestrictedHeaders",
                    prop.isBlank() ? "origin" : prop + ",origin");
        }
    }

    static String originOf(String baseUrl) {
        if (baseUrl == null || baseUrl.isBlank()) {
            return "";
        }
        URI uri = URI.create(baseUrl.strip());
        if (uri.getScheme() != null && uri.getAuthority() != null) {
            return uri.getScheme() + "://" + uri.getAuthority();
        }
        return baseUrl.strip();
    }

    static final String SESSION_COOKIE = "ui2_session";
    private static final Pattern SET_COOKIE = Pattern.compile("(?:^|;\\s*)" + SESSION_COOKIE + "=([^;]+)");

    record Session(String baseUrl, String cookie, String csrf) {
    }

    /** PO 2026-10-20: the administrator's acknowledgement of a manual device job inside business hours. */
    static final String BUSINESS_HOURS_ACK_FLAG = "--business-hours-ack";
    static final String BUSINESS_HOURS_ACK_HEADER = "X-Nexus-Business-Hours-Ack";
    static final String BUSINESS_HOURS_CONFIRM_CODE = "BUSINESS_HOURS_CONFIRM_REQUIRED";

    private final Path home;
    private final HttpClient client;
    private boolean businessHoursAck;

    NexusSessionCli(Path home) {
        this.home = home;
        this.client = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(15))
                .followRedirects(HttpClient.Redirect.NEVER).build();
    }

    HttpClient client() {
        return client;
    }

    static Path defaultHome() {
        String env = OverwatchEnv.get("NEXUS_CLI_HOME");
        return env != null && !env.isBlank() ? Path.of(env) : Path.of(System.getProperty("user.home"), ".nexus-cli");
    }

    static void printUsage() {
        System.out.println("  --business-hours-ack (any command)             security_admin/operation_admin: confirm a manual device job inside");
        System.out.println("                                                 business hours (08:00-20:00 GMT+3); without it such a job answers 409 "
                + BUSINESS_HOURS_CONFIRM_CODE);
        System.out.println("  login <baseUrl> <username> [local|ldap]       (password: NEXUS_CLI_PASSWORD or console)");
        System.out.println("  logout | session");
        System.out.println("  api <GET|POST|PUT> <path> [jsonBody|@file]     the general form: any route the screen calls");
        System.out.println("  devices");
        System.out.println("  system-pods | storage                          service view (pods, CPU, memory) and storage use");
        System.out.println("  notifications | notifications-test <syslog|mail>  remote logging / SMTP relay settings and a test send");
        System.out.println("  notifications-relay-credential [<referenceId>|none]  show or set the SMTP relay login (a credential-store reference id;");
        System.out.println("                                                 never a secret); none = no login. A login needs STARTTLS on");
        System.out.println("  notifications-mail-mode [combined|per_type]    show or set notification.mail.mode: one combined alert mail per cycle and");
        System.out.println("                                                 recipient set (default), or one mail per notification type");
        NotificationRoutesCli.printUsage();
        System.out.println("  ldap                                           LDAP (Active Directory) settings; never the bind password");
        System.out.println("  ldap-set <settings.json> [--password-file <f>] save LDAP settings; the bind password is prompted");
        System.out.println("                                                 (blank keeps the stored one for the same servers)");
        System.out.println("  ldap-test <testUser> [settings.json] [--password-file <f>]");
        System.out.println("  local-auth-mode [ALL_LOCAL|BREAK_GLASS_ONLY]   show or switch which local accounts may sign in");
        LocalPasswordPolicyCli.printUsage();
        System.out.println("  saml                                           SAML (ADFS) settings; never the SP private key");
        System.out.println("  saml-set <settings.json> [--metadata-file <idp.xml>] [--sp-key-file <key.pem>]");
        System.out.println("                                                 save SAML settings; IdP metadata and the SP key come from files");
        System.out.println("  saml-off                                       switch SAML sign-in off (settings are kept)");
        System.out.println("                                                 service bind + user search + group check; no user bind");
        System.out.println("  backups [deviceId]                             fleet or one device's history (with baseline)");
        System.out.println("  backup-run <deviceId> <reason> [backup|snapshot]");
        System.out.println("  backup-run-all <reason>");
        System.out.println("  backup-download <artefactId> <reason> <destPath>");
        System.out.println("  backup-contents <artefactId> | backup-relist <artefactId>");
        System.out.println("  backup-compare <olderArtefactId> <newerArtefactId>");
        System.out.println("  backup-baseline <deviceId> <artefactId|clear>");
        System.out.println("  backup-target <deviceId> on|off");
        System.out.println("  software-history <deviceId>                    when the device's software version / hotfix changed");
        System.out.println("  software-changes [days=90]                     fleet-wide software upgrades in the last N days");
        System.out.println("  backup-deviations                              major deviations and open backup size anomalies");
        System.out.println("  backup-deviation-settings                      the Backups major-change window: days (1 to 30), default 7, source");
        System.out.println("  backup-deviation-settings-set window_days=<1..30|default>   security_admin (audited); default = 7 days");
        System.out.println("  backup-size-accept <deviceId> <reason>         security_admin: accept a new backup size (releases the last-good pin)");
        System.out.println("  policy | policy-set <on|off> <cron> <retentionDays> <snapshotDepth>");
        System.out.println("  backup-store-quotas | backup-store-quota-set <store> <bytes|clear>   per-store storage quota (no quota = unlimited)");
        System.out.println("  jobs [state=.. job_type=.. device_id=.. script_id=.. since=.. until=.. q=.. page=.. page_size=..]");
        System.out.println("  jobs-export <dest.csv> [same filters]");
        System.out.println("  changes [from=.. to=.. kinds=USER,NEXUS_JOB,DEVICE_EVENT vendor=.. device=.. actor=unknown|known cursor=.. limit=..]");
        System.out.println("                                                 Operations > Change feed: who changed what, when (24 h by default; masked for aiview)");
        System.out.println("  inventory-collect <deviceId> | configuration-collect <deviceId>");
        System.out.println("  readiness-run <clusterId> <unitId> [check_point|palo_alto]   HA readiness pre-checks (read-only)");
        System.out.println("  policy-collect <sourceId> [CHANGED_ONLY|FULL] [domainRef]   policy collection of one management source");
        System.out.println("  syslog-measure-start                           measure system/config logs on every enrolled Palo Alto firewall");
        System.out.println("  syslog-collect-start [deviceId]                start the incremental system-log collection (one device, or every supported device)");
        System.out.println("  syslog-spike-review <deviceId>                 one-off Spike Detective layout review of one Check Point gateway (summary in syslog-measurements)");
        System.out.println("  syslog-sources <deviceId>                      per source: cursor, last outcome and run, FAST_ROTATING, horizon, BACKLOG/GAP/UNKNOWN");
        System.out.println("  syslog-chunks <deviceId> [source] [yyyy-MM-dd]  stored chunks: sizes, lines, line times, redactions, outcome");
        System.out.println("  syslog-view <chunkId> [offset=N] [limit=N] [unmasked] [all]   one page (or all pages) of a chunk, masked by default;");
        System.out.println("                                                 unmasked needs system_log_read_unmasked and is on the audit ledger per page");
        System.out.println("  syslog-gaps [deviceId] | syslog-crash-files [deviceId] | syslog-hcp <deviceId>");
        System.out.println("  syslog-health                                  Operations > System health: per device CPU p95 (sar), restarts (cpwd), crash alerts, collection state");
        System.out.println("  syslog-spike-data <deviceId>                   Spike Detective directories: time, member classes, sizes");
        System.out.println("  syslog-settings                                collection settings: retention, caps, the management-server and spike-data switches, the three Device health thresholds, the free-space guard");
        System.out.println("  syslog-settings-set <key>=<value> ...          security_admin; e.g. spike_data_enabled=true raw_retention_days=45 health_cpu_p95_threshold_percent=90 (audited)");
        System.out.println("                                                 Device health settings: health_cpu_p95_threshold_percent (1-100), health_cpu_days_critical (1-7), health_restarts_per_hour_attention (1-60)");
        System.out.println("                                                 Collection free-space guard: min_free_percent (5-50, default 15; later runs only)");
        System.out.println("  log-findings [deviceId] [severity=..] [state=..] [days=..] [limit=..]   log detection findings (layer A), worst first; counts and pointers only");
        System.out.println("  log-finding <id> | log-coverage <deviceId> | log-chips | log-budget [days=7|14|28]   one finding (on a cluster member it carries the peer member's own count, never corroboration); coverage per source and window; the devices-list chip data; the alert-budget counters and, over the days asked (default 28), the findings per vendor, layer, kind and severity and the days over budget");
        System.out.println("  log-retention                                  what the log detection keeps: per table the rows, the oldest day, the last retention pass and the rows it removed (counts only)");
        System.out.println("  log-finding-ack <id> [note]                    operation_admin and above: acknowledge a finding (audited; raised again on a rise or later evidence)");
        LogSuppressionCli.printUsage();
        EventTriggerCli.printUsage();
        EventTriggerRetentionCli.printUsage();
        EventTriggerSilenceCli.printUsage();
        EventTriggerPilotCli.printUsage();
        LogReviewSampleCli.printUsage();
        System.out.println("  log-detection | log-detection-set "+"[enabled=true|false] [shadow_days=N] [p2_enabled=true|false] [notify_critical=true|false] [fleet_min_devices=N] [fleet_spread_days=N] [unparsed_share_pct=N] [card_ce_threshold=N] [card_io_threshold=N] [incident_gap_minutes=N] [expected_window_minutes=N] [budget_median=N] [budget_p95=N] [budget_fleet_day=N] [retention_event_count_days=N] [retention_keep_days=N]"+"   the P1 switch, shadow period, P2 switch, the CRITICAL-card notification switch and the tuning numbers: fleet finding device threshold (2-50, default 3), fleet finding first-seen spread in days (1-7, default 1 = within 24 hours), the share of unparsed lines that makes a window UNPARSED_HIGH in whole percent (1-50, default 5), the scenario card thresholds (card_ce_threshold: corrected memory error lines on one slot per day that raise the memory card, 2-1000, default 10; card_io_threshold: disk I/O error lines in one hour that raise the disk card, 1-100, default 3), the incident gap (incident_gap_minutes: minutes between two findings of one device and one template that still form one incident, 1-240, default 10; applies to evaluations made after the change, stored findings are not regrouped; expected_window_minutes: minutes after a software upgrade or policy install in which a layer B finding is labelled EXPECTED_WINDOW and capped INFO, 1-240, default 30; applies to evaluations made after the change, stored findings are not rewritten) and alert budget targets (median 1-20 default 1, p95 1-50 default 5, fleet day 1-500 default 20) and the retention ages in days: event counts rolled up to days after retention_event_count_days (14-90, default 30), findings, roll-ups and coverage kept retention_keep_days (90-730, default 180; an open finding is kept; lowering removes rows at the next daily pass and cannot be undone); security_admin, audited; the output lists the nine tuning numbers");
        System.out.println("  log-catalog | log-catalog-diff <version> [from-version] | log-catalog-build from=yyyy-mm-dd to=yyyy-mm-dd | log-catalog-freeze <version>   P2 template catalog (security_admin; build and freeze audited)");
        System.out.println("  log-templates-draft <version> [source] [text-filter] [limit=N]   templates of a catalog version (vocabulary form, class, S, prevalence, lines per day, chronic share, active suppressions, the scenario cards its marker feeds, reclassified mark); default 100, at most 500");
        System.out.println("  log-template-reclassify <version> <templateId> [s=0.4] [class=UNCLASSED] reason=\"...\"   security_admin: lower or raise a DRAFT template's S (0.05 to 1) or class, reason 8 to 500 characters (audited; effective only through the freeze)");
        System.out.println("  change-feed-settings                           Changes screen settings: stale-read window, default range, longest range, failed-read look-back");
        System.out.println("  change-feed-settings-set <key>=N|default ...   security_admin (audited), any subset: stale_after_hours 6-720 (default 48), default_range_hours 1-168 (24),");
        System.out.println("                                                 max_range_days 1-31 (31), failure_lookback_days 1-31 (7); the default range may not exceed the longest range");
        System.out.println("  policy-schedule-settings                       Administration > Policy schedules: how many days ahead a schedule end counts as expiring (1 to 90, default 14), after how many days without a hit a rule counts as unused (1 to 3650, default 180), after how many hours a stored policy snapshot counts as stale (1 to 168, default 24) and after how many days as old (1 to 90, default 7), how many object definitions the policy history keeps per change (1 to 2000, default 200), the waiting days between cleanup run stages (1 to 90, default 7), whether long-disabled rule cleanup is on (default on) and after how many disabled days a rule is offered (1 to 3650, default 90)");
        System.out.println("  policy-schedule-settings-set expiring_horizon_days=N|default unused_days=N|default snapshot_stale_hours=N|default snapshot_old_days=N|default history_object_cap=N|default cleanup_wait_days=N|default disabled_cleanup_enabled=true|false|default disabled_cleanup_days=N|default protected_sites=<location>|none   security_admin (audited); any subset of the nine keys; protected_sites is repeated once per IPAM location (rules for those sites are not proposed for disabling only because unused), none clears the list; default sets 14 days, 180 days, 24 hours, 7 days, 200 objects, a 7 day cleanup waiting period, long-disabled cleanup on and 90 disabled days; old (days x 24) must exceed stale (hours)");
        OverviewAttentionSettingsCli.printUsage();
        System.out.println("  snmp-polling                                   Administration > SNMP polling: switch, interval, credentials, scope, last outcomes");
        System.out.println("  snmp-polling-set <key>=<value> ...             security_admin (audited); enabled=true interval_s=300 scope_mode=VENDORS|DEVICES");
        System.out.println("                                                 default_credential_reference_id=<ref>|null; vendor=<vendor>:on|off[:<ref>] (repeat: the");
        System.out.println("                                                 whole vendor list); device=<id>:polled|excluded[:<ref>] (repeat) or devices=none");
        System.out.println("  schedules                                      scheduled job families: ON/OFF/LOCKED, last run, next window, who changed it");
        System.out.println("  schedule-set <family> on|off <reason>          security_admin/operation_admin; audited; inside business hours add "
                + BUSINESS_HOURS_ACK_FLAG);
        System.out.println("                                                 families: " + String.join(", ", SCHEDULE_FAMILIES));
        System.out.println("  syslog-measurements [deviceId] [vendor=..] [source=..] [limit=..]   recorded measurement summaries");
        System.out.println("                                                 (Palo Alto and the numeric Check Point summaries)");
        System.out.println("  pa-cases | pa-case <caseId>                    Packet Analysis cases (expiry: 7 days)");
        System.out.println("  pa-case-create <title> [--payload-zeroing]");
        System.out.println("  pa-upload <caseId> <capture.pcap|.pcapng>      streamed; 2 GB per file");
        System.out.println("  pa-telemetry-upload <caseId> <file.txt> [zone=<id>] [offset=<sec>] [start=<local time>]");
        System.out.println("                                                 host telemetry (sar, vmstat, pidstat, qdisc/softnet, syslog); 200 MB per file");
        System.out.println("  pa-telemetry-align <telemetryId> [zone=<id>] [offset=<sec>] [start=<yyyy-MM-dd HH:mm:ss>]   (no zone = UTC assumed)");
        System.out.println("  pa-telemetry-delete <telemetryId>");
        System.out.println("  pa-analyze <caseId> | pa-run <jobId> | pa-report <jobId> [dest.json]");
        System.out.println("  pa-state <caseId> | pa-flows <caseId> [k=v...] | pa-frames <caseId> [k=v...]");
        System.out.println("  pa-diagnosis <caseId> [k=v...] | pa-charts <caseId> [k=v...] | pa-ladder <caseId> [k=v...]");
        System.out.println("  pa-waterfall <caseId> [k=v...] | pa-timeseries <caseId> [k=v...]");
        System.out.println("  pa-topology-overlay <caseId> [k=v...] | pa-topology-inspect <caseId> [k=v...]");
        System.out.println("  pa-topology-save <caseId> <jsonBody|@file>");
        System.out.println("  pa-findings <caseId> [k=v...] | pa-events <caseId> [k=v...] | pa-dns <caseId> [k=v...]");
        System.out.println("  pa-correlation <caseId>                        Overwatch inventory & policy correlation");
        System.out.println("  pa-device-events <caseId> [finding=<id>] [window_seconds=<5..600>]");
        System.out.println("                                                 stored system-log facts of the path firewalls around a finding (default +-30 s; masked for aiview)");
        System.out.println("  pa-field-diff <caseId> [k=v...]                security_admin; ledgered");
        System.out.println("  pa-export-findings <caseId> [dest.json]");
        System.out.println("  pa-export <caseId> <html|json|csv|xlsx> <dest>  security_admin; ledgered (raw addresses)");
        System.out.println("  pa-expert-report <caseId> <dest.xlsx> [start=<epoch>] [end=<epoch>] [top=<n>]");
        System.out.println("                                                 expert workbook; masked unless security_admin; ledgered");
        System.out.println("  pa-session-evidence <caseId> point=<id> start=<epoch> end=<epoch>");
        System.out.println("  pa-reference-template <caseId> [dest.json]");
        System.out.println("  pa-compare <caseId> [--reference <file.json>] [--against <analysis-export.json>]");
        System.out.println("  pa-download <captureId> <destPath>             security_admin; ledgered");
        System.out.println("  pa-delete <caseId>");
        FailoverCli.printUsage();
        SanitizerCli.printUsage();
        CutoverCli.printUsage();
        SupportBundleCli.printUsage();
        AdvisoryCli.printUsage();
        SshTrustCli.printUsage();
        JobCancelCli.printUsage();
        ManagerReadsCli.printUsage();
        DiscoveryCli.printUsage();
        SessionAdminCli.printUsage();
        LocalIdentitiesCli.printUsage();
        ApiAccountsCli.printUsage();
        DeviceDeleteCli.printUsage();
        OrphanBackupDeleteCli.printUsage();
        DeviceCredentialCli.printUsage();
        AuditRolesCli.printUsage();
        DeviceOnboardingCli.printUsage();
        HttpsCertificateCli.printUsage();
        PlatformReadCli.printUsage();
        JobsCli.printUsage();
        LifecycleCli.printUsage();
        IpamCli.printUsage();
        LogPipelineCli.printUsage();
        LogBacktestCli.printUsage();
        NotificationFeedCli.printUsage();
        ScriptCli.printUsage();
        StaticRouteCli.printUsage();
        LogTemplateCli.printUsage();
        ZonesMatrixCli.printUsage();
        ReportsCli.printUsage();
        AdminAccountsCli.printUsage();
        PathTopologyCli.printUsage();
        PolicyCli.printUsage();
        PolicyProposalCli.printUsage();
        PolicyCleanupRunCli.printUsage();
        RuleUsageLedgerCli.printUsage();
        PolicyOpsCli.printUsage();
        ComplianceCli.printUsage();
        ManagementTreeCli.printUsage();
        ScreenReadsCli.printUsage();
        DeviceReadsCli.printUsage();
        ChangeCli.printUsage();
    }

    /** @return exit code, or -1 when {@code args[0]} is not one of this class's commands */
    int run(String[] rawArgs) {
        String[] args = takeBusinessHoursAck(rawArgs);
        if (args.length == 0) return -1;
        try {
            return switch (args[0]) {
                case "login" -> login(args);
                case "logout" -> logout();
                case "session" -> print(call("GET", "/session/status", null));
                case "api" -> api(args);
                case "devices" -> print(call("GET", "/devices", null));
                case "system-pods" -> print(call("GET", "/api/v2/system/pods", null));
                case "storage" -> print(call("GET", "/api/v2/system/storage", null));
                case "notifications" -> print(call("GET", "/api/v2/config/notifications", null));
                case "notifications-relay-credential" -> relayCredential(args);
                case "notifications-mail-mode" -> mailMode(args);
                case "ldap" -> print(call("GET", LDAP_SETTINGS, null));
                case "ldap-set" -> ldapSet(args);
                case "ldap-test" -> ldapTest(args);
                case "local-auth-mode" -> args.length > 1
                        ? print(call("PUT", LOCAL_AUTH_MODE, json(Map.of("mode", args[1]))))
                        : print(call("GET", LOCAL_AUTH_MODE, null));
                case "local-password-policy", "local-password-policy-set" -> new LocalPasswordPolicyCli(this).run(args);
                case "saml" -> print(call("GET", SAML_SETTINGS, null));
                case "saml-set" -> samlSet(args);
                case "saml-off" -> print(call("PUT", SAML_SETTINGS, "{\"enabled\":false}"));
                case "notifications-routes", "notifications-route", "notifications-test" -> new NotificationRoutesCli(this).run(args);
                case "backups" -> print(call("GET", args.length > 1 ? "/devices/" + args[1] + "/backups" : "/backups", null));
                case "backup-run" -> {
                    require(args, 3, "backup-run <deviceId> <reason> [backup|snapshot]");
                    yield print(call("POST", "/devices/" + args[1] + "/backup/collect",
                            json(Map.of("reason", args[2], "type", args.length > 3 ? args[3] : "backup"))));
                }
                case "backup-run-all" -> {
                    require(args, 2, "backup-run-all <reason>");
                    yield print(call("POST", "/backups/collect-all", json(Map.of("reason", args[1]))));
                }
                case "backup-download" -> backupDownload(args);
                case "backup-contents" -> {
                    require(args, 2, "backup-contents <artefactId>");
                    yield print(call("GET", "/backups/" + args[1] + "/entries", null));
                }
                case "backup-relist" -> {
                    require(args, 2, "backup-relist <artefactId>");
                    yield print(call("POST", "/backups/" + args[1] + "/relist", "{}"));
                }
                case "backup-compare" -> {
                    require(args, 3, "backup-compare <olderArtefactId> <newerArtefactId>");
                    yield print(call("GET", "/backups/" + args[1] + "/compare?with=" + args[2], null));
                }
                case "backup-baseline" -> {
                    require(args, 3, "backup-baseline <deviceId> <artefactId|clear>");
                    Map<String, Object> body = new LinkedHashMap<>();
                    body.put("artefact_id", "clear".equals(args[2]) ? null : args[2]);
                    yield print(call("PUT", "/devices/" + args[1] + "/backup-baseline", json(body)));
                }
                case "backup-target" -> {
                    require(args, 3, "backup-target <deviceId> on|off");
                    yield print(call("PUT", "/devices/" + args[1] + "/backup-target", json(Map.of("enabled", "on".equals(args[2])))));
                }
                case "software-history" -> {
                    require(args, 2, "software-history <deviceId>");
                    yield print(call("GET", "/devices/" + java.net.URLEncoder.encode(args[1], StandardCharsets.UTF_8) + "/software-history", null));
                }
                case "software-changes" -> print(call("GET", "/api/v2/software-history/changes" + queryString(args, 1), null));
                case "backup-deviations" -> print(call("GET", "/api/v2/backups/deviations", null));
                case "backup-deviation-settings" -> {
                    if (args.length != 1) {
                        throw new UsageException("backup-deviation-settings");
                    }
                    yield print(call("GET", BACKUP_DEVIATION_SETTINGS, null));
                }
                case "backup-deviation-settings-set" -> {
                    String usage = "backup-deviation-settings-set window_days=<1..30|default>";
                    if (args.length != 2) {
                        throw new UsageException(usage);
                    }
                    yield print(call("PUT", BACKUP_DEVIATION_SETTINGS, "{\"window_days\":" + windowDays(args[1], usage) + "}"));
                }
                case "backup-size-accept" -> {
                    // V180 / PO decision 2026-10-30: the Backups card's "Accept new size"; the actor is the session.
                    require(args, 3, "backup-size-accept <deviceId> <reason>");
                    yield print(call("POST", "/api/v2/backups/deviations/size-anomalies/"
                            + java.net.URLEncoder.encode(args[1], java.nio.charset.StandardCharsets.UTF_8) + "/accept",
                            json(Map.of("reason", args[2]))));
                }
                case "policy" -> print(call("GET", "/api/v2/backups/policies", null));
                case "backup-store-quotas" -> print(call("GET", "/api/v2/backups/store-quotas", null));
                case "backup-store-quota-set" -> {
                    // V225: the Backup screen's per-store quota editor; "clear" removes the quota (unlimited).
                    require(args, 3, "backup-store-quota-set <store> <bytes|clear>");
                    Object bytes = "clear".equals(args[2]) ? null : (Object) Long.parseLong(args[2]);
                    java.util.Map<String, Object> body = new java.util.HashMap<>();
                    body.put("quota_bytes", bytes);
                    yield print(call("PUT", "/api/v2/backups/store-quotas/"
                            + java.net.URLEncoder.encode(args[1], java.nio.charset.StandardCharsets.UTF_8), json(body)));
                }
                case "policy-set" -> {
                    require(args, 5, "policy-set <on|off> <cron> <retentionDays> <snapshotDepth>");
                    yield print(call("PUT", "/api/v2/backups/policies", json(Map.of(
                            "schedule_enabled", "on".equals(args[1]), "daily_backup_cron", args[2],
                            "backup_retention_days", Integer.parseInt(args[3]), "snapshot_retention_depth", Integer.parseInt(args[4])))));
                }
                case "jobs" -> print(call("GET", "/api/v2/jobs" + queryString(args, 1), null));
                case "changes" -> print(call("GET", "/api/v2/changes/feed" + queryString(args, 1), null));
                case "change-feed-settings" -> print(call("GET", CHANGE_FEED_SETTINGS, null));
                case "change-feed-settings-set" -> {
                    require(args, 2, CHANGE_FEED_SETTINGS_USAGE);
                    yield print(call("PUT", CHANGE_FEED_SETTINGS, changeFeedSettingsBody(args)));
                }
                case "jobs-export" -> {
                    require(args, 2, "jobs-export <dest.csv> [filters]");
                    yield saveTo(call("GET", "/api/v2/jobs/export.csv" + queryString(args, 2), null), Path.of(args[1]));
                }
                case "inventory-collect" -> {
                    require(args, 2, "inventory-collect <deviceId>");
                    yield print(call("POST", "/devices/" + args[1] + "/inventory/collect", "{}"));
                }
                case "configuration-collect" -> {
                    require(args, 2, "configuration-collect <deviceId>");
                    yield print(call("POST", "/devices/" + args[1] + "/configuration/collect", "{}"));
                }
                case "readiness-run" -> {
                    require(args, 3, "readiness-run <clusterId> <unitId> [check_point|palo_alto]");
                    String plane = args.length > 3 && "palo_alto".equals(args[3]) ? "pan-failover" : "cp-failover";
                    Map<String, Object> body = new LinkedHashMap<>();
                    body.put("clusterId", id(args[1]));
                    body.put("unitId", args[2]);
                    yield print(call("POST", "/api/v2/" + plane + "/units/" + id(args[2]) + "/readiness", json(body)));
                }
                case "policy-collect" -> {
                    require(args, 2, "policy-collect <sourceId> [CHANGED_ONLY|FULL] [domainRef]");
                    Map<String, Object> body = new LinkedHashMap<>();
                    body.put("mode", args.length > 2 ? args[2] : "CHANGED_ONLY");
                    if (args.length > 3) body.put("domainRef", args[3]);
                    yield print(call("POST", "/api/v2/policy/sources/"
                            + java.net.URLEncoder.encode(args[1], StandardCharsets.UTF_8) + "/collect", json(body)));
                }
                case "syslog-measure-start" -> print(call("POST", "/api/v2/diagnostics/system-log-measurements/start", "{}"));
                case "syslog-collect-start" -> print(call("POST", "/api/v2/system-logs/collect",
                        args.length > 1 ? json(Map.of("device_id", args[1])) : "{}"));
                case "syslog-spike-review" -> {
                    require(args, 2, "syslog-spike-review <deviceId>");
                    yield print(call("POST", "/api/v2/diagnostics/system-log-measurements/spike-layout-review",
                            json(Map.of("device_id", args[1]))));
                }
                case "syslog-measurements" -> print(call("GET", "/api/v2/diagnostics/system-log-measurements"
                        + queryString(measurementFilters(args), 0), null));
                case "syslog-sources" -> {
                    require(args, 2, "syslog-sources <deviceId>");
                    yield print(call("GET", SYSLOG + "/" + opaque(args[1]) + "/sources", null));
                }
                case "syslog-chunks" -> {
                    require(args, 2, "syslog-chunks <deviceId> [source] [yyyy-MM-dd]");
                    yield print(call("GET", SYSLOG + "/" + opaque(args[1]) + "/chunks" + chunkFilters(args), null));
                }
                case "syslog-view" -> syslogView(args);
                case "syslog-gaps" -> print(call("GET", SYSLOG + "/gaps" + optionalDevice(args), null));
                case "syslog-crash-files" -> print(call("GET", SYSLOG + "/crash-files" + optionalDevice(args), null));
                case "syslog-health" -> print(call("GET", SYSLOG + "/health", null));
                case "syslog-hcp" -> {
                    require(args, 2, "syslog-hcp <deviceId>");
                    yield print(call("GET", SYSLOG + "/" + opaque(args[1]) + "/hcp", null));
                }
                case "syslog-spike-data" -> {
                    require(args, 2, "syslog-spike-data <deviceId>");
                    yield print(call("GET", SYSLOG + "/" + opaque(args[1]) + "/spike-data", null));
                }
                case "schedules" -> print(call("GET", SCHEDULES, null));
                case "schedule-set" -> {
                    require(args, 4, "schedule-set <family> on|off <reason>");
                    yield print(call("PUT", SCHEDULES + "/" + scheduleFamily(args[1]), scheduleBody(args[2], args[3])));
                }
                case "log-findings" -> print(call("GET", LOG_FINDINGS + queryString(logFindingFilters(args), 0), null));
                case "log-finding" -> {
                    require(args, 2, "log-finding <id>");
                    yield print(call("GET", LOG_FINDINGS + "/" + opaque(args[1]), null));
                }
                case "log-finding-ack" -> {
                    require(args, 2, "log-finding-ack <id> [note]");
                    Map<String, Object> body = new LinkedHashMap<>();
                    if (args.length > 2) body.put("note", String.join(" ", java.util.Arrays.copyOfRange(args, 2, args.length)));
                    yield print(call("POST", LOG_FINDINGS + "/" + opaque(args[1]) + "/acknowledge", json(body)));
                }
                case "log-suppress", "log-suppressions", "log-unsuppress" -> new LogSuppressionCli(this).run(args);
                case "event-trigger-status", "event-trigger-receiver", "event-trigger-source-add", "event-trigger-source-remove",
                        "event-trigger-source-bind",
                        "event-trigger-kill-switch", "event-trigger-limits", "event-trigger-limits-set", "event-trigger-timing",
                        "event-trigger-timing-set" -> new EventTriggerCli(this).run(args);
                case "event-trigger-event-retention", "event-trigger-event-retention-set" -> new EventTriggerRetentionCli(this).run(args);
                case "event-trigger-silence-days", "event-trigger-silence-days-set" -> new EventTriggerSilenceCli(this).run(args);
                case "event-trigger-pilot", "event-trigger-counter-retention", "event-trigger-counter-retention-set"
                        -> new EventTriggerPilotCli(this).run(args);
                case "log-review-sample-draw", "log-review-sample-list", "log-review-sample", "log-review-sample-label",
                        "log-review-sample-result" -> new LogReviewSampleCli(this).run(args);
                case "log-coverage" -> {
                    require(args, 2, "log-coverage <deviceId>");
                    yield print(call("GET", LOG_FINDINGS + "/coverage?device_id=" + java.net.URLEncoder.encode(opaque(args[1]), StandardCharsets.UTF_8), null));
                }
                case "log-chips" -> print(call("GET", LOG_FINDINGS + "/chips", null));
                case "log-budget" -> print(call("GET", LOG_FINDINGS + "/budget" + budgetWindow(args), null));
                case "log-retention" -> print(call("GET", LOG_FINDINGS + "/retention", null));
                case "log-templates", "log-template", "log-fleet-findings" -> new LogTemplateCli(this).run(args);
                case "log-detection" -> print(call("GET", LOG_DETECTION_SETTINGS, null));
                case "log-detection-set" -> {
                    require(args, 2, "log-detection-set [enabled=true|false] [shadow_days=N] [p2_enabled=true|false] [notify_critical=true|false] [fleet_min_devices=N] [fleet_spread_days=N] [unparsed_share_pct=N] [card_ce_threshold=N] [card_io_threshold=N] [incident_gap_minutes=N] [expected_window_minutes=N] [budget_median=N] [budget_p95=N] [budget_fleet_day=N] [retention_event_count_days=N] [retention_keep_days=N]");
                    yield print(call("PUT", LOG_DETECTION_SETTINGS, json(logDetectionBody(args))));
                }
                case "log-catalog" -> print(call("GET", LOG_DETECTION_SETTINGS + "/catalogs", null));
                case "log-catalog-diff" -> {
                    require(args, 2, "log-catalog-diff <version> [from-version]");
                    String from = args.length > 2 ? "?from=" + java.net.URLEncoder.encode(opaque(args[2]), StandardCharsets.UTF_8) : "";
                    yield print(call("GET", LOG_DETECTION_SETTINGS + "/catalogs/" + opaque(args[1]) + from, null));
                }
                case "log-catalog-build" -> {
                    require(args, 3, "log-catalog-build from=yyyy-mm-dd to=yyyy-mm-dd");
                    yield print(call("POST", LOG_DETECTION_SETTINGS + "/catalogs", json(settingsBody(args))));
                }
                case "log-catalog-freeze" -> {
                    require(args, 2, "log-catalog-freeze <version>");
                    yield print(call("POST", LOG_DETECTION_SETTINGS + "/catalogs/" + opaque(args[1]) + "/freeze", json(new LinkedHashMap<>())));
                }
                case "log-templates-draft" -> {
                    require(args, 2, "log-templates-draft <version> [source] [text-filter] [limit=N]");
                    HttpResponse<byte[]> response = call("GET", LOG_DETECTION_SETTINGS + "/catalogs/" + opaque(args[1]) + "/templates"
                            + draftTemplateQuery(args), null);
                    int exit = print(response);
                    if (response.statusCode() / 100 == 2) LogTemplateCli.printCatalogStats(new String(response.body(), StandardCharsets.UTF_8));
                    yield exit;
                }
                case "log-template-reclassify" -> {
                    require(args, 4, "log-template-reclassify <version> <templateId> [s=0.4] [class=UNCLASSED] reason=\"...\"");
                    yield print(call("POST", LOG_DETECTION_SETTINGS + "/catalogs/" + opaque(args[1]) + "/reclassify",
                            json(reclassifyBody(args))));
                }
                case "syslog-settings" -> print(call("GET", SYSLOG_SETTINGS, null));
                case "overview-attention-settings", "overview-attention-settings-set" -> new OverviewAttentionSettingsCli(this).run(args);
                case "policy-schedule-settings" -> print(call("GET", POLICY_SCHEDULE_SETTINGS, null));
                case "policy-schedule-settings-set" -> {
                    require(args, 2, "policy-schedule-settings-set expiring_horizon_days=N|default unused_days=N|default snapshot_stale_hours=N|default snapshot_old_days=N|default history_object_cap=N|default cleanup_wait_days=N|default disabled_cleanup_enabled=true|false|default disabled_cleanup_days=N|default protected_sites=<location>|none");
                    yield print(call("PUT", POLICY_SCHEDULE_SETTINGS, policyScheduleSettingsBody(args)));
                }
                case "snmp-polling" -> print(call("GET", SNMP_POLLING, null));
                case "snmp-polling-set" -> {
                    require(args, 2, "snmp-polling-set <key>=<value> [<key>=<value> ...]");
                    yield print(call("PUT", SNMP_POLLING, snmpPollingBody(args)));
                }
                case "syslog-settings-set" -> {
                    require(args, 2, "syslog-settings-set <key>=<value> [<key>=<value> ...]");
                    yield print(call("PUT", SYSLOG_SETTINGS, json(settingsBody(args))));
                }
                case "pa-cases" -> print(call("GET", PA + "/cases", null));
                case "pa-case" -> {
                    require(args, 2, "pa-case <caseId>");
                    yield print(call("GET", PA + "/cases/" + id(args[1]), null));
                }
                case "pa-case-create" -> {
                    require(args, 2, "pa-case-create <title> [--payload-zeroing]");
                    Map<String, Object> body = new LinkedHashMap<>();
                    body.put("title", args[1]);
                    body.put("payload_zeroing", args.length > 2 && "--payload-zeroing".equals(args[2]));
                    yield print(call("POST", PA + "/cases", json(body)));
                }
                case "pa-upload" -> packetUpload(args);
                case "pa-telemetry-upload" -> packetTelemetryUpload(args);
                case "pa-telemetry-align" -> {
                    String usage = "pa-telemetry-align <telemetryId> [zone=<id>] [offset=<sec>] [start=<yyyy-MM-dd HH:mm:ss>]";
                    require(args, 2, usage);
                    yield print(call("PUT", PA + "/telemetry/" + id(args[1]), alignmentBody(args, 2, usage)));
                }
                case "pa-telemetry-delete" -> {
                    require(args, 2, "pa-telemetry-delete <telemetryId>");
                    yield print(call("DELETE", PA + "/telemetry/" + id(args[1]), null));
                }
                case "pa-analyze" -> {
                    require(args, 2, "pa-analyze <caseId>");
                    yield print(call("POST", PA + "/cases/" + id(args[1]) + "/analyze", "{}"));
                }
                case "pa-run" -> {
                    require(args, 2, "pa-run <jobId>");
                    yield print(call("GET", PA + "/runs/" + id(args[1]), null));
                }
                case "pa-report" -> {
                    require(args, 2, "pa-report <jobId> [dest.json]");
                    var response = call("GET", PA + "/runs/" + id(args[1]) + "/report", null);
                    yield args.length > 2 ? saveTo(response, Path.of(args[2])) : print(response);
                }
                case "pa-state" -> packetCaseRead(args, "/state");
                case "pa-flows" -> packetCaseRead(args, "/flows");
                case "pa-frames" -> packetCaseRead(args, "/frames");
                case "pa-diagnosis" -> packetCaseRead(args, "/diagnosis");
                case "pa-charts" -> packetCaseRead(args, "/charts");
                case "pa-ladder" -> packetCaseRead(args, "/ladder");
                case "pa-waterfall" -> packetCaseRead(args, "/waterfall");
                case "pa-timeseries" -> packetCaseRead(args, "/timeseries");
                case "pa-topology-overlay" -> packetCaseRead(args, "/topology/overlay");
                case "pa-topology-inspect" -> packetCaseRead(args, "/topology/inspect");
                case "pa-findings" -> packetCaseRead(args, "/findings");
                case "pa-events" -> packetCaseRead(args, "/events");
                case "pa-dns" -> packetCaseRead(args, "/dns");
                case "pa-correlation" -> packetCaseRead(args, "/correlation");
                case "pa-device-events" -> packetCaseRead(args, "/device-events");
                case "pa-field-diff" -> packetCaseRead(args, "/field-diff");
                case "pa-export-findings" -> {
                    require(args, 2, "pa-export-findings <caseId> [dest.json]");
                    var response = call("GET", PA + "/cases/" + id(args[1]) + "/export/findings", null);
                    yield args.length > 2 ? saveTo(response, Path.of(args[2])) : print(response);
                }
                case "pa-export" -> {
                    require(args, 4, "pa-export <caseId> <html|json|csv|xlsx> <dest>");
                    if (!List.of("html", "json", "csv", "xlsx").contains(args[2])) {
                        throw new UsageException("format must be html, json, csv or xlsx, got: " + args[2]);
                    }
                    yield saveTo(call("GET", PA + "/cases/" + id(args[1]) + "/export/download?format=" + args[2], null),
                            Path.of(args[3]));
                }
                case "pa-expert-report" -> packetExpertReport(args);
                case "pa-session-evidence" -> packetCaseRead(args, "/sessions/evidence");
                case "pa-reference-template" -> {
                    require(args, 2, "pa-reference-template <caseId> [dest.json]");
                    var response = call("GET", PA + "/cases/" + id(args[1]) + "/reference/template", null);
                    yield args.length > 2 ? saveTo(response, Path.of(args[2])) : print(response);
                }
                case "pa-compare" -> packetCompare(args);
                case "pa-topology-save" -> {
                    require(args, 3, "pa-topology-save <caseId> <jsonBody|@file>");
                    String body = args[2].startsWith("@") ? Files.readString(Path.of(args[2].substring(1))) : args[2];
                    yield print(call("PUT", PA + "/cases/" + id(args[1]) + "/topology", body));
                }
                case "pa-download" -> packetDownload(args);
                case "pa-delete" -> {
                    require(args, 2, "pa-delete <caseId>");
                    yield print(call("DELETE", PA + "/cases/" + id(args[1]), null));
                }
                default -> {
                    int failover = new FailoverCli(this).run(args);
                    if (failover != -1) yield failover;
                    int cutover = new CutoverCli(this).run(args);
                    if (cutover != -1) yield cutover;
                    int bundles = new SupportBundleCli(this).run(args);
                    if (bundles != -1) yield bundles;
                    int advisories = new AdvisoryCli(this).run(args);
                    if (advisories != -1) yield advisories;
                    int sshTrust = new SshTrustCli(this).run(args);
                    if (sshTrust != -1) yield sshTrust;
                    int jobCancel = new JobCancelCli(this).run(args);
                    if (jobCancel != -1) yield jobCancel;
                    int managerReads = new ManagerReadsCli(this).run(args);
                    if (managerReads != -1) yield managerReads;
                    int discovery = new DiscoveryCli(this).run(args);
                    if (discovery != -1) yield discovery;
                    int sessionAdmin = new SessionAdminCli(this).run(args);
                    if (sessionAdmin != -1) yield sessionAdmin;
                    int localIdentities = new LocalIdentitiesCli(this).run(args);
                    if (localIdentities != -1) yield localIdentities;
                    int deviceDelete = new DeviceDeleteCli(this).run(args);
                    if (deviceDelete != -1) yield deviceDelete;
                    int orphanBackupDelete = new OrphanBackupDeleteCli(this).run(args);
                    if (orphanBackupDelete != -1) yield orphanBackupDelete;
                    int deviceCredential = new DeviceCredentialCli(this).run(args);
                    if (deviceCredential != -1) yield deviceCredential;
                    int auditRoles = new AuditRolesCli(this).run(args);
                    if (auditRoles != -1) yield auditRoles;
                    int deviceOnboarding = new DeviceOnboardingCli(this).run(args);
                    if (deviceOnboarding != -1) yield deviceOnboarding;
                    int httpsCertificate = new HttpsCertificateCli(this).run(args);
                    if (httpsCertificate != -1) yield httpsCertificate;
                    int platformReads = new PlatformReadCli(this).run(args);
                    if (platformReads != -1) yield platformReads;
                    int jobsCommands = new JobsCli(this).run(args);
                    if (jobsCommands != -1) yield jobsCommands;
                    int lifecycle = new LifecycleCli(this).run(args);
                    if (lifecycle != -1) yield lifecycle;
                    int ipam = new IpamCli(this).run(args);
                    if (ipam != -1) yield ipam;
                    int logPipeline = new LogPipelineCli(this).run(args);
                    if (logPipeline != -1) yield logPipeline;
                    int logBacktest = new LogBacktestCli(this).run(args);
                    if (logBacktest != -1) yield logBacktest;
                    int notificationFeed = new NotificationFeedCli(this).run(args);
                    if (notificationFeed != -1) yield notificationFeed;
                    int scripts = new ScriptCli(this).run(args);
                    if (scripts != -1) yield scripts;
                    int staticRoute = new StaticRouteCli(this).run(args);
                    if (staticRoute != -1) yield staticRoute;
                    int zoneMatrix = new ZonesMatrixCli(this).run(args);
                    if (zoneMatrix != -1) yield zoneMatrix;
                    int reports = new ReportsCli(this).run(args);
                    if (reports != -1) yield reports;
                    int adminAccounts = new AdminAccountsCli(this).run(args);
                    if (adminAccounts != -1) yield adminAccounts;
                    int pathTopology = new PathTopologyCli(this).run(args);
                    if (pathTopology != -1) yield pathTopology;
                    int policyScreens = new PolicyCli(this).run(args);
                    if (policyScreens != -1) yield policyScreens;
                    int policyProposals = new PolicyProposalCli(this).run(args);
                    if (policyProposals != -1) yield policyProposals;
                    int cleanupRuns = new PolicyCleanupRunCli(this).run(args);
                    if (cleanupRuns != -1) yield cleanupRuns;
                    int ledger = new RuleUsageLedgerCli(this).run(args);
                    if (ledger != -1) yield ledger;
                    int compliance = new ComplianceCli(this).run(args);
                    if (compliance != -1) yield compliance;
                    int managementTree = new ManagementTreeCli(this).run(args);
                    if (managementTree != -1) yield managementTree;
                    int change = new ChangeCli(this).run(args);
                    if (change != -1) yield change;
                    int screenReads = new ScreenReadsCli(this).run(args);
                    if (screenReads != -1) yield screenReads;
                    int deviceReads = new DeviceReadsCli(this).run(args);
                    if (deviceReads != -1) yield deviceReads;
                    int policyOps = new PolicyOpsCli(this).run(args);
                    if (policyOps != -1) yield policyOps;
                    int apiAccounts = new ApiAccountsCli(this).run(args);
                    yield apiAccounts != -1 ? apiAccounts : new SanitizerCli(this).run(args);
                }
            };
        } catch (IllegalArgumentException e) {
            System.err.println(e.getMessage().startsWith("usage: ") ? e.getMessage() : "usage: " + e.getMessage());
            return 2;
        } catch (UsageException e) {
            System.err.println("usage: " + e.getMessage());
            return 2;
        } catch (IOException | InterruptedException e) {
            System.err.println("FAILED: " + e.getMessage());
            return 1;
        }
    }

    private static final class UsageException extends RuntimeException {
        UsageException(String message) {
            super(message);
        }
    }

    private static final String NOTIFICATIONS = "/api/v2/config/notifications";
    private static final Pattern RELAY_CREDENTIAL_FIELD = Pattern.compile("\"smtp_credential_ref\"\\s*:\\s*(null|\"(?:[^\"\\\\]|\\\\.)*\")");

    /**
     * SMTP relay login (SCRIPT_EXECUTION_CONTRACT 3.5): without an argument the current reference id; with one, the saved
     * notification settings are read, the one field is replaced, and they are saved through the same route the screen uses
     * (security_admin, validated and audited there). Only the reference id is ever read or sent, never a secret.
     */
    private int relayCredential(String[] args) throws IOException, InterruptedException {
        HttpResponse<byte[]> current = call("GET", NOTIFICATIONS, null);
        if (current.statusCode() / 100 != 2) {
            return print(current);
        }
        if (args.length < 2) {
            Matcher found = RELAY_CREDENTIAL_FIELD.matcher(new String(current.body(), StandardCharsets.UTF_8));
            System.out.println("{\"smtp_credential_ref\":" + (found.find() ? found.group(1) : "null") + "}");
            return 0;
        }
        String value = "none".equals(args[1]) ? "null" : "\"" + escape(args[1]) + "\"";
        String body = new String(current.body(), StandardCharsets.UTF_8);
        String replacement = Matcher.quoteReplacement("\"smtp_credential_ref\":" + value);
        Matcher found = RELAY_CREDENTIAL_FIELD.matcher(body);
        String updated = found.find()
                ? found.replaceFirst(replacement)
                : body.replaceFirst("\\{", Matcher.quoteReplacement("{\"smtp_credential_ref\":" + value + ","));
        return print(call("PUT", NOTIFICATIONS, updated));
    }

    private static final Pattern MAIL_MODE_FIELD = Pattern.compile("\"mail_mode\"\\s*:\\s*\"(?:[^\"\\\\]|\\\\.)*\"");

    /**
     * notification.mail.mode: without an argument the current mode; with {@code combined} or {@code per_type}, the saved
     * settings are read, the one field is replaced and they are saved through the screen's own route (security_admin,
     * validated and audited there).
     */
    private int mailMode(String[] args) throws IOException, InterruptedException {
        HttpResponse<byte[]> current = call("GET", NOTIFICATIONS, null);
        if (current.statusCode() / 100 != 2) {
            return print(current);
        }
        String body = new String(current.body(), StandardCharsets.UTF_8);
        Matcher found = MAIL_MODE_FIELD.matcher(body);
        if (args.length < 2) {
            System.out.println("{" + (found.find() ? found.group() : "\"mail_mode\":\"combined\"") + "}");
            return 0;
        }
        if (!"combined".equals(args[1]) && !"per_type".equals(args[1])) {
            throw new UsageException("notifications-mail-mode [combined|per_type]");
        }
        String replacement = Matcher.quoteReplacement("\"mail_mode\":\"" + args[1] + "\"");
        String updated = found.find()
                ? found.replaceFirst(replacement)
                : body.replaceFirst("\\{", Matcher.quoteReplacement("{" + replacement + ","));
        return print(call("PUT", NOTIFICATIONS, updated));
    }

    /** The Backups major-change window ({@code backup-deviation-settings} / {@code -set}; security_admin to set). */
    static final String BACKUP_DEVIATION_SETTINGS = "/api/v2/backups/deviations/settings";

    /** {@code window_days=N} as a JSON number, or {@code window_days=default} as the default 7; the server checks the range. */
    private static String windowDays(String argument, String usage) {
        String prefix = "window_days=";
        if (!argument.startsWith(prefix)) {
            throw new UsageException(usage);
        }
        String value = argument.substring(prefix.length());
        if (value.equals("default")) {
            return "7";
        }
        if (!value.matches("[0-9]{1,9}")) {
            throw new UsageException(usage);
        }
        return value;
    }

    private static void require(String[] args, int count, String usage) {
        if (args.length < count) {
            throw new UsageException(usage);
        }
    }

    /** Removes {@link #BUSINESS_HOURS_ACK_FLAG} wherever it stands and remembers it for every call this run makes. */
    String[] takeBusinessHoursAck(String[] args) {
        List<String> rest = new ArrayList<>();
        for (String arg : args) {
            if (BUSINESS_HOURS_ACK_FLAG.equals(arg)) businessHoursAck = true;
            else rest.add(arg);
        }
        return rest.toArray(String[]::new);
    }

    boolean businessHoursAck() {
        return businessHoursAck;
    }

    // ---- session ----------------------------------------------------------------------------------

    private int login(String[] args) throws IOException, InterruptedException {
        require(args, 3, "login <baseUrl> <username> [local|ldap]");
        String baseUrl = args[1].replaceAll("/+$", "");
        String mechanism = args.length > 3 ? args[3] : "local";
        char[] password = readPassword();
        if (password == null || password.length == 0) {
            System.err.println("LOGIN_REFUSED: no password (set NEXUS_CLI_PASSWORD or run on a console)");
            return 2;
        }
        String body;
        try {
            body = json(Map.of("username", args[2], "password", new String(password), "mechanism_id", mechanism));
        } finally {
            java.util.Arrays.fill(password, '\0');
        }
        HttpResponse<byte[]> response = client.send(HttpRequest.newBuilder(URI.create(baseUrl + "/login"))
                .header("Content-Type", "application/json").POST(HttpRequest.BodyPublishers.ofString(body)).build(),
                HttpResponse.BodyHandlers.ofByteArray());
        if (response.statusCode() != 200) {
            System.err.println("LOGIN_REFUSED: HTTP " + response.statusCode() + " " + snippet(response.body()));
            return 1;
        }
        String cookie = response.headers().allValues("Set-Cookie").stream()
                .map(SET_COOKIE::matcher).filter(Matcher::find).map(m -> m.group(1)).findFirst().orElse(null);
        if (cookie == null) {
            System.err.println("LOGIN_REFUSED: no " + SESSION_COOKIE + " cookie in the response");
            return 1;
        }
        HttpResponse<byte[]> status = client.send(HttpRequest.newBuilder(URI.create(baseUrl + "/session/status"))
                .header("Cookie", SESSION_COOKIE + "=" + cookie).GET().build(), HttpResponse.BodyHandlers.ofByteArray());
        String csrf = jsonString(new String(status.body(), StandardCharsets.UTF_8), "csrf_token").orElse("");
        saveSession(new Session(baseUrl, cookie, csrf));
        System.out.println("logged in to " + baseUrl + " as " + args[2] + "; session stored under " + home);
        return 0;
    }

    private int logout() throws IOException, InterruptedException {
        Optional<Session> session = loadSession();
        if (session.isPresent()) {
            call("POST", "/session/logout", "{}");
        }
        Files.deleteIfExists(sessionFile());
        System.out.println("logged out");
        return 0;
    }

    static final String LDAP_SETTINGS = "/api/v2/config/ldap";
    /** Migration plan Step 3: the local-account scope (CLI parity with Administration > Directory). */
    static final String LOCAL_AUTH_MODE = "/api/v2/config/local-auth-mode";

    /** Migration plan Step 4: the SAML (ADFS) settings and group mapping (CLI parity with Administration > SAML sign-in). */
    static final String SAML_SETTINGS = "/api/v2/config/saml";

    /**
     * {@code saml-set <settings.json> [--metadata-file <idp.xml>] [--sp-key-file <key.pem>]}: the settings file never holds the
     * SP private key; the IdP metadata XML is pasted from a file (nothing is fetched).
     */
    private int samlSet(String[] args) throws IOException, InterruptedException {
        require(args, 2, "saml-set <settings.json> [--metadata-file <idp.xml>] [--sp-key-file <key.pem>]");
        String settings = Files.readString(Path.of(args[1]), StandardCharsets.UTF_8);
        String metadata = optionValue(args, "--metadata-file");
        if (metadata != null) settings = withStringField(settings, "idpMetadataXml", Files.readString(Path.of(metadata), StandardCharsets.UTF_8));
        String key = optionValue(args, "--sp-key-file");
        if (key != null) settings = withStringField(settings, "spPrivateKeyPem", Files.readString(Path.of(key), StandardCharsets.UTF_8));
        return print(call("PUT", SAML_SETTINGS, settings));
    }

    private static String optionValue(String[] args, String name) {
        for (int i = 0; i + 1 < args.length; i++) if (name.equals(args[i])) return args[i + 1];
        return null;
    }

    /** Puts {@code field} first in a JSON object as a string, overriding any value the object carried. */
    static String withStringField(String objectJson, String field, String value) {
        String trimmed = objectJson.strip();
        if (!trimmed.startsWith("{") || !trimmed.endsWith("}")) throw new IllegalArgumentException("settings must be a JSON object");
        String inner = trimmed.substring(1, trimmed.length() - 1).strip()
                .replaceAll("\"" + java.util.regex.Pattern.quote(field) + "\"\\s*:\\s*(\"(\\\\.|[^\"\\\\])*\"|null)\\s*,?", "");
        inner = inner.strip();
        if (inner.endsWith(",")) inner = inner.substring(0, inner.length() - 1);
        String entry = "\"" + field + "\":\"" + escape(value) + "\"";
        return "{" + entry + (inner.isEmpty() ? "" : "," + inner) + "}";
    }

    /** {@code ldap-set <settings.json> [--password-file <f>]}: the settings file never holds the password. */
    private int ldapSet(String[] args) throws IOException, InterruptedException {
        require(args, 2, "ldap-set <settings.json> [--password-file <f>]");
        String settings = Files.readString(Path.of(args[1]), StandardCharsets.UTF_8);
        return print(call("PUT", LDAP_SETTINGS, withBindPassword(settings, ldapBindPassword(args))));
    }

    /** {@code ldap-test <testUser> [settings.json] [--password-file <f>]}: without a file, the saved settings. */
    private int ldapTest(String[] args) throws IOException, InterruptedException {
        require(args, 2, "ldap-test <testUser> [settings.json] [--password-file <f>]");
        String settings = args.length > 2 && !args[2].startsWith("--")
                ? Files.readString(Path.of(args[2]), StandardCharsets.UTF_8)
                : new String(call("GET", LDAP_SETTINGS, null).body(), StandardCharsets.UTF_8);
        String password = args.length > 2 && !args[2].startsWith("--") || hasOption(args, "--password-file")
                ? ldapBindPassword(args) : "";
        return print(call("POST", LDAP_SETTINGS + "/test", "{\"settings\":" + withBindPassword(settings, password)
                + ",\"testUser\":\"" + escape(args[1]) + "\"}"));
    }

    private static boolean hasOption(String[] args, String name) {
        for (String arg : args) if (name.equals(arg)) return true;
        return false;
    }

    /** From {@code --password-file}, else a no-echo prompt; blank keeps the stored password. */
    private static String ldapBindPassword(String[] args) throws IOException {
        for (int i = 0; i + 1 < args.length; i++) {
            if ("--password-file".equals(args[i])) {
                String value = Files.readString(Path.of(args[i + 1]), StandardCharsets.UTF_8);
                return value.endsWith("\n") ? value.substring(0, value.length() - 1) : value;
            }
        }
        java.io.Console console = System.console();
        if (console == null) return "";
        char[] typed = console.readPassword("LDAP bind password (blank keeps the stored one): ");
        return typed == null ? "" : new String(typed);
    }

    /** Puts {@code bindPassword} first in a JSON object, overriding any value the file carried. */
    static String withBindPassword(String settingsJson, String password) {
        String trimmed = settingsJson.strip();
        if (!trimmed.startsWith("{") || !trimmed.endsWith("}")) throw new IllegalArgumentException("settings must be a JSON object");
        String inner = trimmed.substring(1, trimmed.length() - 1).strip()
                .replaceAll("\"bindPassword\"\\s*:\\s*(\"(\\\\.|[^\"\\\\])*\"|null)\\s*,?", "");
        String field = "\"bindPassword\":\"" + escape(password) + "\"";
        return "{" + field + (inner.isEmpty() ? "" : "," + inner) + "}";
    }

    private static char[] readPassword() {
        String env = OverwatchEnv.get("NEXUS_CLI_PASSWORD");
        if (env != null && !env.isEmpty()) {
            return env.toCharArray();
        }
        java.io.Console console = System.console();
        return console == null ? null : console.readPassword("password: ");
    }

    Path sessionFile() {
        return home.resolve("session.json");
    }

    void saveSession(Session session) throws IOException {
        Files.createDirectories(home);
        Path file = sessionFile();
        Files.writeString(file, json(Map.of("base_url", session.baseUrl(), "cookie", session.cookie(), "csrf", session.csrf())));
        try {
            Files.setPosixFilePermissions(file, PosixFilePermissions.fromString("rw-------"));
        } catch (UnsupportedOperationException ignored) {
            // not a POSIX filesystem; the directory is the user's own
        }
    }

    Optional<Session> loadSession() throws IOException {
        Path file = sessionFile();
        if (!Files.exists(file)) {
            return Optional.empty();
        }
        String text = Files.readString(file);
        return Optional.of(new Session(jsonString(text, "base_url").orElse(""), jsonString(text, "cookie").orElse(""),
                jsonString(text, "csrf").orElse("")));
    }

    // ---- http -------------------------------------------------------------------------------------

    private int api(String[] args) throws IOException, InterruptedException {
        require(args, 3, "api <GET|POST|PUT> <path> [jsonBody|@file]");
        String body = null;
        if (args.length > 3) {
            body = args[3].startsWith("@") ? Files.readString(Path.of(args[3].substring(1))) : args[3];
        }
        return print(call(args[1].toUpperCase(java.util.Locale.ROOT), args[2], body));
    }

    HttpResponse<byte[]> call(String method, String path, String jsonBody) throws IOException, InterruptedException {
        return call(method, path, jsonBody, Map.of());
    }

    HttpResponse<byte[]> call(String method, String path, String jsonBody, Map<String, String> extraHeaders)
            throws IOException, InterruptedException {
        Session session = loadSession().orElseThrow(() -> new UsageException("not logged in: run 'login <baseUrl> <username>' first"));
        HttpRequest.Builder request = HttpRequest.newBuilder(URI.create(session.baseUrl() + path))
                .header("Cookie", SESSION_COOKIE + "=" + session.cookie())
                .header("Accept", "*/*");
        if (extraHeaders != null) {
            extraHeaders.forEach(request::header);
        }
        if (!"GET".equals(method)) {
            request.header("X-CSRF-Token", session.csrf())
                    .header("Origin", originOf(session.baseUrl()))
                    .header("Content-Type", "application/json");
            if (businessHoursAck) request.header(BUSINESS_HOURS_ACK_HEADER, "true");
            request.method(method, HttpRequest.BodyPublishers.ofString(jsonBody == null ? "" : jsonBody, StandardCharsets.UTF_8));
        } else {
            request.GET();
        }
        return client.send(request.build(), HttpResponse.BodyHandlers.ofByteArray());
    }

    private int backupDownload(String[] args) throws IOException, InterruptedException {
        require(args, 4, "backup-download <artefactId> <reason> <destPath>");
        Session session = loadSession().orElseThrow(() -> new UsageException("not logged in"));
        HttpRequest request = HttpRequest.newBuilder(URI.create(session.baseUrl() + "/backups/" + args[1] + "/download"))
                .header("Cookie", SESSION_COOKIE + "=" + session.cookie())
                .header("X-CSRF-Token", session.csrf())
                .header("Origin", originOf(session.baseUrl()))
                .header("Content-Type", "application/json")
                .POST(HttpRequest.BodyPublishers.ofString(json(Map.of("reason", args[2])))).build();
        HttpResponse<InputStream> response = client.send(request, HttpResponse.BodyHandlers.ofInputStream());
        if (response.statusCode() != 200) {
            try (InputStream in = response.body()) {
                System.err.println("REFUSED: HTTP " + response.statusCode() + " " + snippet(in.readNBytes(2000)));
            }
            return 1;
        }
        Path dest = Path.of(args[3]);
        try (InputStream in = response.body()) {
            Files.copy(in, dest, StandardCopyOption.REPLACE_EXISTING);
        }
        System.out.println("downloaded " + Files.size(dest) + " bytes to " + dest);
        System.out.println("WARNING: the archive may carry secret-bearing files; the copy is yours to protect from here on.");
        return 0;
    }

    // ---- packet analysis (PO decision record 2026-10-15; same routes and gates as the screen) ---------------

    static final String PA = "/api/v2/packet-analysis";
    private static final Pattern OPAQUE_ID = Pattern.compile("[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}");

    static String id(String value) {
        if (!OPAQUE_ID.matcher(value).matches()) throw new UsageException("identifiers are opaque UUIDs, got: " + value);
        return value;
    }

    private int packetCaseRead(String[] args, String subPath) throws IOException, InterruptedException {
        require(args, 2, args[0] + " <caseId> [key=value...]");
        return print(call("GET", PA + "/cases/" + id(args[1]) + subPath + queryString(args, 2), null));
    }

    /**
     * The expert report workbook of a case. The optional {@code start}/{@code end} (epoch seconds) select the event
     * window explicitly, {@code top} the number of longest transactions; the service decides raw or masked values.
     */
    private int packetExpertReport(String[] args) throws IOException, InterruptedException {
        String usage = "pa-expert-report <caseId> <dest.xlsx> [start=<epoch>] [end=<epoch>] [top=<n>]";
        require(args, 3, usage);
        for (int i = 3; i < args.length; i++) {
            int eq = args[i].indexOf('=');
            String key = eq > 0 ? args[i].substring(0, eq) : args[i];
            String value = eq > 0 ? args[i].substring(eq + 1) : "";
            if (!List.of("start", "end", "top").contains(key) || value.isEmpty() || !value.matches("[0-9]+(\\.[0-9]+)?")) {
                throw new UsageException(usage);
            }
        }
        return saveTo(call("GET", PA + "/cases/" + id(args[1]) + "/export/expert-report" + queryString(args, 3), null),
                Path.of(args[2]));
    }

    /** The upload body, streamed from disk: one multipart part named {@code file}, never read into memory. */
    static HttpRequest.BodyPublisher multipartFile(Path file, String boundary) throws IOException {
        String name = file.getFileName().toString().replace("\"", "_").replace("\r", "_").replace("\n", "_");
        return HttpRequest.BodyPublishers.concat(
                HttpRequest.BodyPublishers.ofString("--" + boundary + "\r\nContent-Disposition: form-data; name=\"file\"; filename=\""
                        + name + "\"\r\nContent-Type: application/octet-stream\r\n\r\n", StandardCharsets.UTF_8),
                HttpRequest.BodyPublishers.ofFile(file),
                HttpRequest.BodyPublishers.ofString("\r\n--" + boundary + "--\r\n", StandardCharsets.UTF_8));
    }

    /** Compares the saved report with a reference template and/or a previous analysis export (both JSON files). */
    private int packetCompare(String[] args) throws IOException, InterruptedException {
        String usage = "pa-compare <caseId> [--reference <file.json>] [--against <analysis-export.json>]";
        require(args, 4, usage);
        StringBuilder body = new StringBuilder("{");
        boolean reference = false;
        boolean against = false;
        for (int i = 2; i < args.length; i += 2) {
            if (i + 1 >= args.length) throw new UsageException(usage);
            boolean isReference = "--reference".equals(args[i]);
            if (!isReference && !"--against".equals(args[i])) throw new UsageException(usage);
            if (isReference ? reference : against) throw new UsageException(usage);
            Path file = Path.of(args[i + 1]);
            if (!Files.isRegularFile(file)) throw new UsageException("no such file: " + file);
            if (reference || against) body.append(',');
            body.append(isReference ? "\"reference\":" : "\"against\":").append(Files.readString(file, StandardCharsets.UTF_8));
            if (isReference) reference = true; else against = true;
        }
        return print(call("POST", PA + "/cases/" + id(args[1]) + "/compare", body.append('}').toString()));
    }

    private int packetUpload(String[] args) throws IOException, InterruptedException {
        require(args, 3, "pa-upload <caseId> <capture.pcap|.pcapng>");
        Session session = loadSession().orElseThrow(() -> new UsageException("not logged in"));
        Path file = Path.of(args[2]);
        if (!Files.isRegularFile(file)) throw new UsageException("no such file: " + file);
        String boundary = "nexus-cli-" + java.util.UUID.randomUUID();
        HttpRequest request = HttpRequest.newBuilder(URI.create(session.baseUrl() + PA + "/cases/" + id(args[1]) + "/captures"))
                .header("Cookie", SESSION_COOKIE + "=" + session.cookie()).header("X-CSRF-Token", session.csrf())
                .header("Origin", originOf(session.baseUrl()))
                .header("Content-Type", "multipart/form-data; boundary=" + boundary)
                .POST(multipartFile(file, boundary)).build();
        System.err.println("uploading " + Files.size(file) + " bytes");
        return print(client.send(request, HttpResponse.BodyHandlers.ofByteArray()));
    }

    /**
     * Uploads a host telemetry text file (streamed from disk). The upload itself carries no alignment; when {@code zone},
     * {@code offset} or {@code start} are given they are set right after, so the file is never left half-described.
     */
    private int packetTelemetryUpload(String[] args) throws IOException, InterruptedException {
        String usage = "pa-telemetry-upload <caseId> <file.txt> [zone=<id>] [offset=<sec>] [start=<yyyy-MM-dd HH:mm:ss>]";
        require(args, 3, usage);
        String body = args.length > 3 ? alignmentBody(args, 3, usage) : null;
        Session session = loadSession().orElseThrow(() -> new UsageException("not logged in"));
        Path file = Path.of(args[2]);
        if (!Files.isRegularFile(file)) throw new UsageException("no such file: " + file);
        String boundary = "nexus-cli-" + java.util.UUID.randomUUID();
        HttpRequest request = HttpRequest.newBuilder(URI.create(session.baseUrl() + PA + "/cases/" + id(args[1]) + "/telemetry"))
                .header("Cookie", SESSION_COOKIE + "=" + session.cookie()).header("X-CSRF-Token", session.csrf())
                .header("Origin", originOf(session.baseUrl()))
                .header("Content-Type", "multipart/form-data; boundary=" + boundary)
                .POST(multipartFile(file, boundary)).build();
        System.err.println("uploading " + Files.size(file) + " bytes");
        HttpResponse<byte[]> uploaded = client.send(request, HttpResponse.BodyHandlers.ofByteArray());
        int status = print(uploaded);
        if (status != 0 || body == null) return status;
        String telemetryId = jsonString(new String(uploaded.body(), StandardCharsets.UTF_8), "telemetry_id")
                .orElseThrow(() -> new IOException("the service did not return a telemetry id"));
        return print(call("PUT", PA + "/telemetry/" + id(telemetryId), body));
    }

    /** {@code zone=}, {@code offset=} and {@code start=} as the alignment JSON; anything else is a usage error. */
    private static String alignmentBody(String[] args, int from, String usage) {
        Map<String, Object> body = new LinkedHashMap<>();
        for (int i = from; i < args.length; i++) {
            int eq = args[i].indexOf('=');
            String key = eq > 0 ? args[i].substring(0, eq) : args[i];
            String value = eq > 0 ? args[i].substring(eq + 1) : "";
            if (value.isEmpty() || body.size() >= 3) throw new UsageException(usage);
            switch (key) {
                case "zone" -> body.put("time_zone", value);
                case "offset" -> {
                    if (!value.matches("[+-]?[0-9]{1,6}")) throw new UsageException(usage);
                    body.put("offset_seconds", Integer.parseInt(value.startsWith("+") ? value.substring(1) : value));
                }
                case "start" -> body.put("anchor_local", value);
                default -> throw new UsageException(usage);
            }
        }
        return json(body);
    }

    private int packetDownload(String[] args) throws IOException, InterruptedException {
        require(args, 3, "pa-download <captureId> <destPath>");
        Session session = loadSession().orElseThrow(() -> new UsageException("not logged in"));
        HttpRequest request = HttpRequest.newBuilder(URI.create(session.baseUrl() + PA + "/captures/" + id(args[1]) + "/download"))
                .header("Cookie", SESSION_COOKIE + "=" + session.cookie()).GET().build();
        HttpResponse<InputStream> response = client.send(request, HttpResponse.BodyHandlers.ofInputStream());
        if (response.statusCode() != 200) {
            try (InputStream in = response.body()) {
                System.err.println("REFUSED: HTTP " + response.statusCode() + " " + snippet(in.readNBytes(2000)));
            }
            return response.statusCode() == 401 || response.statusCode() == 403 ? 3 : 1;
        }
        Path dest = Path.of(args[2]);
        try (InputStream in = response.body()) {
            Files.copy(in, dest, StandardCopyOption.REPLACE_EXISTING);
        }
        System.out.println("downloaded " + Files.size(dest) + " bytes to " + dest);
        System.out.println("WARNING: a capture is raw evidence (7-day retention in Overwatch); the copy is yours to protect.");
        return 0;
    }

    static int print(HttpResponse<byte[]> response) {
        String body = new String(response.body(), StandardCharsets.UTF_8);
        if (response.statusCode() / 100 == 2) {
            System.out.println(body);
            return 0;
        }
        if (response.statusCode() == 409 && jsonString(body, "code").filter(BUSINESS_HOURS_CONFIRM_CODE::equals).isPresent()) {
            System.err.println(BUSINESS_HOURS_CONFIRM_CODE + ": " + jsonString(body, "message").orElse("business hours")
                    + " Nothing was submitted; repeat the command with " + BUSINESS_HOURS_ACK_FLAG + " to confirm.");
            return 1;
        }
        System.err.println("HTTP " + response.statusCode() + ": " + body);
        return response.statusCode() == 401 || response.statusCode() == 403 ? 3 : 1;
    }

    static int saveTo(HttpResponse<byte[]> response, Path dest) throws IOException {
        if (response.statusCode() / 100 != 2) {
            return print(response);
        }
        Files.write(dest, response.body());
        System.out.println("wrote " + response.body().length + " bytes to " + dest);
        return 0;
    }

    // ---- system logs, phase B read side (DEVICE_SYSTEM_LOG_PHASE_B_CONTRACT.md section 14) ---------------------------------

    static final String SYSLOG = "/api/v2/system-logs";
    /** The settings row (section 14, {@code syslog-settings} / {@code syslog-settings-set}; security_admin). */
    static final String SYSLOG_SETTINGS = "/api/v2/config/system-logs";
    /** Log detection engine P1 (design section 9 CLI parity): findings, coverage, chips, budget and the switch. */
    static final String LOG_FINDINGS = "/api/v2/log-findings";
    static final String LOG_DETECTION_SETTINGS = "/api/v2/config/log-detection";
    private static final Pattern OPAQUE_TOKEN = Pattern.compile("[A-Za-z0-9_.:-]{1,128}");
    private static final Pattern DAY = Pattern.compile("[0-9]{4}-[0-9]{2}-[0-9]{2}");
    /** {@code syslog-view ... all} stops after this many pages (256 KiB each at most): a runaway guard, not a limit of the route. */
    private static final int SYSLOG_ALL_PAGE_CAP = 400;

    static String opaque(String value) {
        if (!OPAQUE_TOKEN.matcher(value).matches()) throw new UsageException("identifiers are opaque tokens (letters, digits, _ . : -), got: " + value);
        return value;
    }

    /** {@code ?deviceId=..} for the lists that take an optional device. */
    static String optionalDevice(String[] args) {
        return args.length > 1 ? "?deviceId=" + java.net.URLEncoder.encode(opaque(args[1]), StandardCharsets.UTF_8) : "";
    }

    /** {@code syslog-chunks <deviceId> [source] [day]}: a word shaped yyyy-MM-dd is the day, any other word the source. */
    static String chunkFilters(String[] args) {
        String source = null, day = null;
        for (int i = 2; i < args.length; i++) {
            if (DAY.matcher(args[i]).matches() && day == null) day = args[i];
            else if (source == null && OPAQUE_TOKEN.matcher(args[i]).matches() && !DAY.matcher(args[i]).matches()) source = args[i];
            else throw new UsageException("syslog-chunks <deviceId> [source] [yyyy-MM-dd], got: " + args[i]);
        }
        List<String> pairs = new ArrayList<>();
        if (source != null) pairs.add("source=" + source);
        if (day != null) pairs.add("day=" + day);
        return pairs.isEmpty() ? "" : "?" + String.join("&", pairs);
    }

    /**
     * {@code syslog-view <chunkId> [offset=N] [limit=N] [unmasked] [all]}: the page text goes to standard output (so it can
     * be piped), the paging facts to standard error. Masked unless {@code unmasked} is given; the route refuses an
     * unmasked request from a session without the right, and writes a ledger row for every unmasked page.
     */
    private int syslogView(String[] args) throws IOException, InterruptedException {
        String usage = "syslog-view <chunkId> [offset=N] [limit=N] [unmasked] [all]";
        require(args, 2, usage);
        String chunk = opaque(args[1]);
        long offset = 0;
        String limit = null;
        boolean unmasked = false, all = false;
        for (int i = 2; i < args.length; i++) {
            if ("unmasked".equals(args[i])) unmasked = true;
            else if ("all".equals(args[i])) all = true;
            else if (args[i].startsWith("offset=") && args[i].substring(7).matches("[0-9]{1,18}")) offset = Long.parseLong(args[i].substring(7));
            else if (args[i].startsWith("limit=") && args[i].substring(6).matches("[0-9]{1,9}")) limit = args[i].substring(6);
            else throw new UsageException(usage + ", got: " + args[i]);
        }
        if (unmasked) System.err.println("NOTICE: unmasked view; every page is recorded on the audit ledger.");
        for (int page = 1; page <= (all ? SYSLOG_ALL_PAGE_CAP : 1); page++) {
            String query = "?offset=" + offset + (limit == null ? "" : "&limit=" + limit) + (unmasked ? "&unmasked=true" : "");
            HttpResponse<byte[]> response = call("GET", SYSLOG + "/chunks/" + chunk + "/text" + query, null);
            if (response.statusCode() / 100 != 2) return print(response);
            System.out.write(response.body(), 0, response.body().length);
            System.out.flush();
            String next = response.headers().firstValue("X-Syslog-Next-Offset").orElse("");
            boolean eof = "true".equals(response.headers().firstValue("X-Syslog-Eof").orElse("true"));
            System.err.println("-- masked=" + response.headers().firstValue("X-Syslog-Masked").orElse("?")
                    + response.headers().firstValue("X-Syslog-Mask-Rules").map(r -> " rules=" + r).orElse("")
                    + " offset=" + offset + " next_offset=" + next + " lines=" + response.headers().firstValue("X-Syslog-Lines").orElse("?")
                    + " eof=" + eof);
            if (eof || !next.matches("[0-9]{1,18}") || Long.parseLong(next) <= offset) return 0;
            if (!all) return 0;
            offset = Long.parseLong(next);
        }
        System.err.println("-- stopped after " + SYSLOG_ALL_PAGE_CAP + " pages; continue with offset=" + offset);
        return 0;
    }

    /**
     * {@code syslog-settings-set <key>=<value> ...}: every argument is one documented setting. {@code true}/{@code false}
     * become JSON booleans and a run of digits a JSON number, so the service sees the same types the screen sends; any
     * other value is sent as a string and refused by the service with the key named. Keys are the service's own
     * closed list; a key outside it is refused there too, so a misspelt key never silently changes nothing.
     */
    /** The Changes screen's settings ({@code change-feed-settings} / {@code change-feed-settings-set}; the write is security_admin). */
    static final String CHANGE_FEED_SETTINGS = "/api/v2/changes/settings";
    /** The keys of the Changes settings and the defaults {@code <key>=default} returns to; the service holds the same numbers. */
    static final java.util.Map<String, Integer> CHANGE_FEED_DEFAULTS = java.util.Map.of(
            "stale_after_hours", 48, "default_range_hours", 24, "max_range_days", 31, "failure_lookback_days", 7);
    private static final java.util.List<String> CHANGE_FEED_KEYS =
            java.util.List.of("stale_after_hours", "default_range_hours", "max_range_days", "failure_lookback_days");
    static final String CHANGE_FEED_SETTINGS_USAGE = "change-feed-settings-set stale_after_hours=N|default default_range_hours=N|default "
            + "max_range_days=N|default failure_lookback_days=N|default (any subset)";

    /**
     * {@code change-feed-settings-set <key>=N|default ...}: one to four arguments, each key at most once. A run of digits is
     * sent as a JSON number, {@code default} as the setting's default (48 / 24 / 31 / 7), any other value as a string that
     * the service refuses with the allowed range. A key outside the four is usage, never a call.
     */
    static String changeFeedSettingsBody(String[] args) {
        if (args.length < 2 || args.length > 1 + CHANGE_FEED_KEYS.size()) throw new UsageException(CHANGE_FEED_SETTINGS_USAGE + ", got: " + String.join(" ", args));
        java.util.Map<String, String> typed = new java.util.LinkedHashMap<>();
        for (int i = 1; i < args.length; i++) {
            int eq = args[i].indexOf('=');
            String key = eq < 0 ? "" : args[i].substring(0, eq);
            if (!CHANGE_FEED_KEYS.contains(key) || typed.containsKey(key)) throw new UsageException(CHANGE_FEED_SETTINGS_USAGE + ", got: " + String.join(" ", args));
            String value = args[i].substring(eq + 1).strip();
            if (value.isEmpty()) throw new UsageException(CHANGE_FEED_SETTINGS_USAGE);
            typed.put(key, value.equals("default") ? Integer.toString(CHANGE_FEED_DEFAULTS.get(key))
                    : value.matches("[0-9]{1,18}") ? value : "\"" + escape(value) + "\"");
        }
        StringBuilder body = new StringBuilder("{");
        typed.forEach((key, value) -> body.append(body.length() > 1 ? "," : "").append('"').append(key).append("\":").append(value));
        return body.append('}').toString();
    }

    /** Administration > Policy schedules ({@code policy-schedule-settings} / {@code policy-schedule-settings-set}; the write is security_admin). */
    static final String POLICY_SCHEDULE_SETTINGS = "/api/v2/policy/schedule-settings";
    /** The default expiring horizon the service declares ({@code default_days}); {@code default} on the command line sends it. */
    static final int POLICY_SCHEDULE_DEFAULT_DAYS = 14;
    /** The default "unused for N days" threshold the service declares ({@code unused_default_days}). */
    static final int POLICY_UNUSED_DEFAULT_DAYS = 180;
    /** The default snapshot freshness thresholds the service declares: stale after 24 hours, old after 7 days. */
    static final int POLICY_SNAPSHOT_STALE_DEFAULT_HOURS = 24, POLICY_SNAPSHOT_OLD_DEFAULT_DAYS = 7;
    /** The default per-change object cap of the policy history the service declares ({@code history_object_cap_default}). */
    static final int POLICY_HISTORY_OBJECT_CAP_DEFAULT = 200;
    /** The cleanup run defaults the service declares: the waiting days between stages and the long-disabled threshold. */
    static final int POLICY_CLEANUP_WAIT_DEFAULT_DAYS = 7, POLICY_DISABLED_CLEANUP_DEFAULT_DAYS = 90;

    /**
     * {@code policy-schedule-settings-set expiring_horizon_days=N|default unused_days=N|default snapshot_stale_hours=N|default
     * snapshot_old_days=N|default history_object_cap=N|default cleanup_wait_days=N|default disabled_cleanup_enabled=true|false|default
     * disabled_cleanup_days=N|default protected_sites=<location>|none}: any subset of the nine keys, each once except
     * {@code protected_sites}, given once per location ({@code none} or {@code default} sends the empty list); a run of digits is a JSON number, {@code default}
     * sends the default (14 days, 180 days, 24 hours, 7 days, 200 objects, 7 days, true, 90 days), any other value is sent as a string and refused by the service
     * with the allowed range in its words (1 to 90, 1 to 3650, 1 to 168, 1 to 90 and 1 to 2000). Any other key, a repeated key or no key is
     * usage, never a call.
     */
    private static final java.util.Set<String> POLICY_SCHEDULE_KEYS = java.util.Set.of("expiring_horizon_days", "unused_days", "snapshot_stale_hours", "snapshot_old_days", "history_object_cap", "cleanup_wait_days", "disabled_cleanup_enabled", "disabled_cleanup_days");

    static String policyScheduleSettingsBody(String[] args) {
        String usage = "policy-schedule-settings-set expiring_horizon_days=N|default and/or unused_days=N|default and/or snapshot_stale_hours=N|default and/or snapshot_old_days=N|default and/or history_object_cap=N|default and/or cleanup_wait_days=N|default and/or disabled_cleanup_enabled=true|false|default and/or disabled_cleanup_days=N|default and/or protected_sites=<location> (once per location)|none";
        if (args.length < 2) throw new UsageException(usage);
        java.util.LinkedHashMap<String, String> typed = new java.util.LinkedHashMap<>();
        java.util.List<String> sites = new java.util.ArrayList<>();
        boolean noSites = false;
        for (int i = 1; i < args.length; i++) {
            int eq = args[i].indexOf('=');
            String key = eq > 0 ? args[i].substring(0, eq) : "";
            if (key.equals("protected_sites")) {
                String name = args[i].substring(eq + 1).strip();
                boolean none = name.equals("none") || name.equals("default");
                if (name.isEmpty() || noSites || (none && !sites.isEmpty())) throw new UsageException(usage + ", got: " + args[i]);
                if (none) noSites = true;
                else sites.add("\"" + escape(name) + "\"");
                // The one place in the order typed; the list is filled in after the loop.
                typed.putIfAbsent(key, "");
                continue;
            }
            if (!POLICY_SCHEDULE_KEYS.contains(key)) throw new UsageException(usage + ", got: " + args[i]);
            if (typed.containsKey(key)) throw new UsageException(usage + ", " + key + " given twice");
            String value = args[i].substring(eq + 1).strip();
            if (key.equals("disabled_cleanup_enabled")) {
                typed.put(key, value.equals("default") ? "true" : value.equals("true") || value.equals("false") ? value : "\"" + escape(value) + "\"");
                continue;
            }
            int fallback = switch (key) {
                case "unused_days" -> POLICY_UNUSED_DEFAULT_DAYS;
                case "cleanup_wait_days" -> POLICY_CLEANUP_WAIT_DEFAULT_DAYS;
                case "disabled_cleanup_days" -> POLICY_DISABLED_CLEANUP_DEFAULT_DAYS;
                case "snapshot_stale_hours" -> POLICY_SNAPSHOT_STALE_DEFAULT_HOURS;
                case "snapshot_old_days" -> POLICY_SNAPSHOT_OLD_DEFAULT_DAYS;
                case "history_object_cap" -> POLICY_HISTORY_OBJECT_CAP_DEFAULT;
                default -> POLICY_SCHEDULE_DEFAULT_DAYS;
            };
            typed.put(key, value.equals("default") ? String.valueOf(fallback) : value.matches("[0-9]{1,9}") ? value : "\"" + escape(value) + "\"");
        }
        if (typed.containsKey("protected_sites")) typed.put("protected_sites", "[" + String.join(",", sites) + "]");
        StringBuilder body = new StringBuilder("{");
        typed.forEach((key, value) -> body.append(body.length() > 1 ? "," : "").append('"').append(key).append("\":").append(value));
        return body.append('}').toString();
    }

    /** Administration > SNMP polling ({@code snmp-polling} / {@code snmp-polling-set}; security_admin). */
    static final String SNMP_POLLING = "/api/v2/config/snmp-polling";
    private static final Pattern SNMP_ROW = Pattern.compile("([A-Za-z0-9_.:-]{1,128}?):(on|off|polled|excluded)(?::([A-Za-z0-9_.:-]{1,128}))?");

    /**
     * {@code snmp-polling-set}: scalar keys as {@link #settingsBody} types them ({@code null} is JSON null);
     * {@code vendor=<vendor>:on|off[:<ref>]} and {@code device=<id>:polled|excluded[:<ref>]} build the vendor and device
     * lists (each sent whole, as the screen does); {@code devices=none} sends an empty device list. The service validates
     * every key and value and refuses the whole body on any problem.
     */
    static String snmpPollingBody(String[] args) {
        List<String> scalars = new ArrayList<>();
        List<String> vendors = new ArrayList<>();
        List<String> devices = new ArrayList<>();
        boolean clearDevices = false;
        for (int i = 1; i < args.length; i++) {
            int eq = args[i].indexOf('=');
            String key = eq > 0 ? args[i].substring(0, eq) : "";
            String value = eq > 0 ? args[i].substring(eq + 1).strip() : "";
            if (key.equals("vendor") || key.equals("device")) {
                Matcher m = SNMP_ROW.matcher(value);
                boolean vendor = key.equals("vendor");
                if (!m.matches() || vendor != (m.group(2).equals("on") || m.group(2).equals("off"))) {
                    throw new UsageException(vendor ? "vendor=<vendor>:on|off[:<credentialRef>], got: " + args[i]
                            : "device=<deviceId>:polled|excluded[:<credentialRef>], got: " + args[i]);
                }
                boolean in = m.group(2).equals("on") || m.group(2).equals("polled");
                String row = "{\"" + (vendor ? "vendor" : "device_id") + "\":\"" + escape(m.group(1)) + "\",\"in_scope\":" + in
                        + ",\"credential_reference_id\":" + (m.group(3) == null ? "null" : "\"" + escape(m.group(3)) + "\"") + "}";
                (vendor ? vendors : devices).add(row);
            } else if (key.equals("devices") && value.equals("none")) {
                clearDevices = true;
            } else if (key.matches("[a-z][a-z0-9_]{0,63}") && !key.equals("vendors") && !key.equals("devices")) {
                String typed;
                if (value.equals("true") || value.equals("false") || value.equals("null") || value.matches("[0-9]{1,18}")) typed = value;
                else typed = "\"" + escape(value) + "\"";
                scalars.add("\"" + key + "\":" + typed);
            } else {
                throw new UsageException("snmp-polling-set <key>=<value> [<key>=<value> ...], got: " + args[i]);
            }
        }
        if (clearDevices && !devices.isEmpty()) throw new UsageException("devices=none and device=... cannot be combined");
        List<String> parts = new ArrayList<>(scalars);
        if (!vendors.isEmpty()) parts.add("\"vendors\":[" + String.join(",", vendors) + "]");
        if (!devices.isEmpty() || clearDevices) parts.add("\"devices\":[" + String.join(",", devices) + "]");
        return "{" + String.join(",", parts) + "}";
    }

    /** The CLI names of the tuning numbers (V340 and the fleet finding spread) and the keys the settings write carries. */
    private static final Map<String, String> LOG_DETECTION_TUNING_KEYS = Map.of("fleet_min_devices", "fleet_finding_min_devices",
            "fleet_spread_days", "fleet_finding_spread_days",
            "budget_median", "budget_median_device_week", "budget_p95", "budget_p95_device_week",
            "card_io_threshold", "card_io_error_threshold");

    private static final String UNPARSED_SHARE_PCT = "unparsed_share_pct";

    /** {@code log-detection-set}: the generic typed pairs, with the short tuning names renamed to the keys the route reads. */
    static Map<String, Object> logDetectionBody(String[] args) {
        Map<String, Object> body = new java.util.LinkedHashMap<>();
        for (var e : settingsBody(args).entrySet()) {
            if (e.getKey().equals(UNPARSED_SHARE_PCT)) {
                // Whole percent on the command line, basis points of lines on the wire (V383): 5 is 500.
                if (!(e.getValue() instanceof Long pct) || pct < 1 || pct > 50) {
                    throw new UsageException(UNPARSED_SHARE_PCT + "=N: a whole number from 1 to 50 (percent of a window's lines)");
                }
                body.put("unparsed_share_bp", pct * 100);
                continue;
            }
            body.put(LOG_DETECTION_TUNING_KEYS.getOrDefault(e.getKey(), e.getKey()), e.getValue());
        }
        return body;
    }

    static Map<String, Object> settingsBody(String[] args) {
        Map<String, Object> body = new java.util.LinkedHashMap<>();
        for (int i = 1; i < args.length; i++) {
            int eq = args[i].indexOf('=');
            String key = eq > 0 ? args[i].substring(0, eq) : "";
            if (!key.matches("[a-z][a-z0-9_]{0,63}")) {
                throw new UsageException("syslog-settings-set <key>=<value> [<key>=<value> ...], got: " + args[i]);
            }
            String value = args[i].substring(eq + 1).strip();
            Object typed;
            if ("true".equals(value) || "false".equals(value)) typed = Boolean.valueOf(value);
            else if (value.matches("[0-9]{1,18}")) typed = Long.valueOf(value);
            else typed = value;
            body.put(key, typed);
        }
        return body;
    }

    /** {@code log-templates-draft <version> [source] [text-filter] [limit=N]}: the first bare word is the source, the next the text. */
    static String draftTemplateQuery(String[] args) {
        List<String> pairs = new ArrayList<>();
        int bare = 0;
        for (int i = 2; i < args.length; i++) {
            if (args[i].startsWith("limit=")) {
                pairs.add("limit=" + java.net.URLEncoder.encode(args[i].substring(6), StandardCharsets.UTF_8));
            } else if (bare == 0) {
                pairs.add("source=" + java.net.URLEncoder.encode(opaque(args[i]), StandardCharsets.UTF_8));
                bare++;
            } else if (bare == 1) {
                pairs.add("q=" + java.net.URLEncoder.encode(args[i], StandardCharsets.UTF_8));
                bare++;
            } else {
                throw new UsageException("log-templates-draft <version> [source] [text-filter] [limit=N], got: " + args[i]);
            }
        }
        return pairs.isEmpty() ? "" : "?" + String.join("&", pairs);
    }

    /**
     * {@code log-template-reclassify <version> <templateId> [s=0.4] [class=UNCLASSED] reason="..."}: S is sent as the number
     * written; the words after {@code reason=} that are not another key belong to the reason (an unquoted reason still works).
     */
    static Map<String, Object> reclassifyBody(String[] args) {
        Map<String, Object> body = new java.util.LinkedHashMap<>();
        body.put("template_id", opaque(args[2]));
        StringBuilder reason = null;
        for (int i = 3; i < args.length; i++) {
            String a = args[i];
            if (a.startsWith("s=") && reason == null) {
                try {
                    body.put("s_weight", new java.math.BigDecimal(a.substring(2).strip()));
                } catch (NumberFormatException e) {
                    throw new UsageException("s= is a number such as 0.4, got: " + a);
                }
            } else if (a.startsWith("class=") && reason == null) {
                body.put("template_class", a.substring(6).strip());
            } else if (a.startsWith("reason=") && reason == null) {
                reason = new StringBuilder(a.substring(7));
            } else if (reason != null) {
                reason.append(' ').append(a);
            } else {
                throw new UsageException("log-template-reclassify <version> <templateId> [s=0.4] [class=UNCLASSED] reason=\"...\", got: " + a);
            }
        }
        if (reason == null) throw new UsageException("log-template-reclassify needs reason=\"...\" (8 to 500 characters)");
        body.put("reason", reason.toString().strip());
        return body;
    }

    /** {@code syslog-measurements [deviceId] [vendor=..] [source=..] [limit=..]}: a bare word is the device id. */
    static String[] measurementFilters(String[] args) {
        List<String> filters = new ArrayList<>();
        for (int i = 1; i < args.length; i++) {
            if (args[i].indexOf('=') > 0) {
                filters.add(args[i]);
            } else if (filters.stream().noneMatch(f -> f.startsWith("device_id="))) {
                filters.add("device_id=" + args[i]);
            } else {
                throw new UsageException("syslog-measurements [deviceId] [vendor=..] [source=..] [limit=..], got: " + args[i]);
            }
        }
        return filters.toArray(new String[0]);
    }

    /** {@code log-findings [deviceId] [severity=..] [state=..] [days=..] [limit=..]}: a bare word is the device id. */
    static String[] logFindingFilters(String[] args) {
        List<String> filters = new ArrayList<>();
        for (int i = 1; i < args.length; i++) {
            if (args[i].indexOf('=') > 0) {
                filters.add(args[i]);
            } else if (filters.stream().noneMatch(f -> f.startsWith("device_id="))) {
                filters.add("device_id=" + opaque(args[i]));
            } else {
                throw new UsageException("log-findings [deviceId] [severity=..] [state=..] [days=..] [limit=..], got: " + args[i]);
            }
        }
        return filters.toArray(new String[0]);
    }

    /** {@code log-budget [days=7|14|28]}: the breakdown window; the server refuses any other value, the CLI says so first. */
    static String budgetWindow(String[] args) {
        if (args.length > 2) throw new UsageException("log-budget [days=7|14|28]");
        if (args.length == 1) return "";
        String a = args[1];
        if (!a.startsWith("days=") || !(a.equals("days=7") || a.equals("days=14") || a.equals("days=28"))) {
            throw new UsageException("log-budget [days=7|14|28], got: " + a);
        }
        return "?window_days=" + a.substring("days=".length());
    }

    static String queryString(String[] args, int from) {
        List<String> pairs = new ArrayList<>();
        for (int i = from; i < args.length; i++) {
            int eq = args[i].indexOf('=');
            if (eq <= 0) {
                throw new UsageException("filters are key=value pairs, got: " + args[i]);
            }
            pairs.add(java.net.URLEncoder.encode(args[i].substring(0, eq), StandardCharsets.UTF_8) + "="
                    + java.net.URLEncoder.encode(args[i].substring(eq + 1), StandardCharsets.UTF_8));
        }
        return pairs.isEmpty() ? "" : "?" + String.join("&", pairs);
    }

    // ---- tiny json (no dependency in this module) ------------------------------------------------

    /** V203: Administration > Platform > Scheduled jobs, the same routes as the screen. */
    static final String SCHEDULES = "/api/v2/config/scheduled-jobs";
    static final java.util.List<String> SCHEDULE_FAMILIES = java.util.List.of("discovery_refresh", "nightly_inventory",
            "configuration_refresh", "ha_readiness", "scheduled_backup", "system_log_collection");

    /** One of the closed family names; anything else is a usage error before a request is sent. */
    static String scheduleFamily(String family) {
        if (!SCHEDULE_FAMILIES.contains(family))
            throw new UsageException("schedule-set: family must be one of " + String.join(", ", SCHEDULE_FAMILIES) + ", got: " + family);
        return family;
    }

    /** {@code on|off} and the reason, as the screen sends them. */
    static String scheduleBody(String state, String reason) {
        if (!"on".equals(state) && !"off".equals(state))
            throw new UsageException("schedule-set <family> on|off <reason>, got: " + state);
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("enabled", "on".equals(state));
        body.put("reason", reason);
        return json(body);
    }

    static String json(Map<String, ?> fields) {
        StringBuilder sb = new StringBuilder("{");
        boolean first = true;
        for (Map.Entry<String, ?> entry : fields.entrySet()) {
            if (!first) {
                sb.append(',');
            }
            first = false;
            sb.append('"').append(escape(entry.getKey())).append("\":");
            Object value = entry.getValue();
            if (value == null) {
                sb.append("null");
            } else if (value instanceof Number || value instanceof Boolean) {
                sb.append(value);
            } else {
                sb.append('"').append(escape(String.valueOf(value))).append('"');
            }
        }
        return sb.append('}').toString();
    }

    static String escape(String s) {
        StringBuilder sb = new StringBuilder();
        for (char c : s.toCharArray()) {
            switch (c) {
                case '"' -> sb.append("\\\"");
                case '\\' -> sb.append("\\\\");
                case '\n' -> sb.append("\\n");
                case '\r' -> sb.append("\\r");
                case '\t' -> sb.append("\\t");
                default -> {
                    if (c < 0x20) {
                        sb.append(String.format("\\u%04x", (int) c));
                    } else {
                        sb.append(c);
                    }
                }
            }
        }
        return sb.toString();
    }

    static Optional<String> jsonString(String json, String key) {
        Matcher m = Pattern.compile("\"" + Pattern.quote(key) + "\"\\s*:\\s*\"((?:[^\"\\\\]|\\\\.)*)\"").matcher(json);
        return m.find() ? Optional.of(m.group(1).replace("\\\"", "\"").replace("\\\\", "\\")) : Optional.empty();
    }

    private static String snippet(byte[] body) {
        String s = new String(body, StandardCharsets.UTF_8).strip();
        return s.length() > 300 ? s.substring(0, 300) + "..." : s;
    }
}
