package com.securityexpert.nexus.ui2.cli;

import java.io.IOException;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;

/**
 * CLI parity for the Reports screen (Reports R1, {@code REPORTS_R1_CONTRACT.md}; the ZM-01 evidence report and the POL-01
 * Policy Insights proposal report (PDF, CSV, XLSX; Part R lane R-6) are generated through the same routes; backlog {@code zone_matrix_delivery}, standing directive {@code cli_parity_for_every_ui_action}):
 * one named command per route of {@code ReportsController}, same routes, session cookie, CSRF token and role gates as the
 * screen. A request body is the controller's {@code ReportRequest} as one JSON argument or {@code @file}; the CLI never
 * adds, renames or corrects a field and applies no default of its own. The output is the server's answer, so the server's
 * refusals (including {@code BLOCKS_NOT_PERMITTED} and the aiview and RAW refusals) are the CLI's output. A download is
 * written by the same helper as the other file-producing commands.
 */
final class ReportsCli {

    static final String BASE = "/api/v2/reports";
    private final NexusSessionCli cli;

    ReportsCli(NexusSessionCli cli) {
        this.cli = cli;
    }

    static void printUsage() {
        System.out.println("  report-catalogue | report-runs [limit] [--template ID] [--state S] [--limit N] [--before CURSOR] | report-run <runId>   Reports: templates and permissions; history; one run (state, parameters)");
        System.out.println("  report-preview <jsonBody|@file>                body: template_id, from, to, framework, projection, format, policy_id, outcome, include_blocks_appendix, assessment_id, license_scope, proposal_id, finding_queue, unused_days, source_addresses (SRC-01: up to 20 pasted addresses; policy_id names the entry policy, optional), labels (RPT-02, RPT-03, RPT-17, LIC-01, ZM-01: label ids, comma separated) (POL-01: proposal_id, or policy_id with finding_queue and unused_days; format PDF, CSV or XLSX)");
        System.out.println("  report-generate <jsonBody|@file>               same body; starts a run (202), prints the run id and state the server returns");
        System.out.println("  report-settings | report-settings-set retention_days=<1-365|default>   how many days newly generated report files stay available (set: security_admin, audited; files already stored keep their expiry)");
        System.out.println("  report-download <runId> <dest>                 the finished report file of one run (replaces an existing dest)");
    }

    private static final String RUNS_USAGE = "report-runs [limit] [--limit N] [--template ID] [--state STATE] [--before CURSOR]";

    /**
     * The history query string: the optional positional limit and the four options reach the route unchanged (the
     * server validates template, state and cursor and clamps the limit); only a non-numeric limit is refused here.
     */
    private static String runsQuery(String[] args) {
        String limit = null;
        String template = null;
        String state = null;
        String before = null;
        for (int i = 1; i < args.length; i++) {
            String a = args[i];
            if (a.startsWith("--")) {
                if (i + 1 >= args.length) throw new IllegalArgumentException("usage: " + RUNS_USAGE);
                String value = args[++i];
                switch (a) {
                    case "--limit" -> limit = requireSingle(limit, value);
                    case "--template" -> template = requireSingle(template, value);
                    case "--state" -> state = requireSingle(state, value);
                    case "--before" -> before = requireSingle(before, value);
                    default -> throw new IllegalArgumentException("usage: " + RUNS_USAGE);
                }
            } else {
                limit = requireSingle(limit, a);
            }
        }
        if (limit != null && !limit.matches("[0-9]{1,9}")) throw new IllegalArgumentException("usage: limit is a whole number");
        List<String> parts = new ArrayList<>();
        if (limit != null) parts.add("limit=" + limit);
        if (template != null) parts.add("template=" + enc(template));
        if (state != null) parts.add("state=" + enc(state));
        if (before != null) parts.add("before=" + enc(before));
        return parts.isEmpty() ? "" : "?" + String.join("&", parts);
    }

    private static String requireSingle(String current, String value) {
        if (current != null) throw new IllegalArgumentException("usage: " + RUNS_USAGE);
        return value;
    }

    private static String enc(String v) {
        return URLEncoder.encode(v, StandardCharsets.UTF_8);
    }

    /** @return exit code, or -1 when {@code args[0]} is not a reports command */
    int run(String[] args) throws IOException, InterruptedException {
        return switch (args[0]) {
            case "report-catalogue" -> {
                requireExactly(args, 1, "report-catalogue");
                yield NexusSessionCli.print(cli.call("GET", BASE + "/catalogue", null));
            }
            case "report-runs" -> {
                yield NexusSessionCli.print(cli.call("GET", BASE + "/runs" + runsQuery(args), null));
            }
            case "report-run" -> {
                requireExactly(args, 2, "report-run <runId>");
                yield NexusSessionCli.print(cli.call("GET", BASE + "/runs/" + NexusSessionCli.id(args[1]), null));
            }
            case "report-preview" -> {
                requireExactly(args, 2, "report-preview <jsonBody|@file>");
                yield NexusSessionCli.print(cli.call("POST", BASE + "/preview", body(args[1])));
            }
            case "report-generate" -> {
                requireExactly(args, 2, "report-generate <jsonBody|@file>");
                yield NexusSessionCli.print(cli.call("POST", BASE + "/runs", body(args[1])));
            }
            case "report-settings" -> {
                requireExactly(args, 1, "report-settings");
                yield NexusSessionCli.print(cli.call("GET", BASE + "/settings", null));
            }
            case "report-settings-set" -> {
                requireExactly(args, 2, SETTINGS_USAGE);
                yield NexusSessionCli.print(cli.call("PUT", BASE + "/settings", settingsBody(args[1])));
            }
            case "report-download" -> {
                requireExactly(args, 3, "report-download <runId> <dest>");
                String route = BASE + "/runs/" + NexusSessionCli.id(args[1]) + "/download";
                yield NexusSessionCli.saveTo(cli.call("GET", route, null), Path.of(args[2]));
            }
            default -> -1;
        };
    }

    private static final String SETTINGS_USAGE = "report-settings-set retention_days=<whole number|default>";
    private static final java.util.regex.Pattern DEFAULT_DAYS = java.util.regex.Pattern.compile("\"default_days\"\\s*:\\s*([0-9]{1,9})");

    /**
     * {@code retention_days=N} is sent as given (the server holds the bounds and refuses a value outside them);
     * {@code retention_days=default} asks the server for its {@code default_days} first and sends that, so the CLI keeps
     * no default of its own.
     */
    private String settingsBody(String argument) throws IOException, InterruptedException {
        if (!argument.startsWith("retention_days=")) throw new IllegalArgumentException("usage: " + SETTINGS_USAGE);
        String value = argument.substring("retention_days=".length());
        if (value.equals("default")) {
            var current = cli.call("GET", BASE + "/settings", null);
            java.util.regex.Matcher m = DEFAULT_DAYS.matcher(new String(current.body(), StandardCharsets.UTF_8));
            if (current.statusCode() / 100 != 2 || !m.find()) {
                throw new IllegalArgumentException("the server did not name its default retention days (HTTP " + current.statusCode() + "); nothing was changed");
            }
            value = m.group(1);
        }
        if (!value.matches("[0-9]{1,9}")) throw new IllegalArgumentException("usage: " + SETTINGS_USAGE);
        return "{\"retention_days\":" + value + "}";
    }

    /** A JSON argument, or {@code @file}; sent as given, the server validates it. */
    private static String body(String argument) throws IOException {
        return argument.startsWith("@") ? Files.readString(Path.of(argument.substring(1))) : argument;
    }

    private static void requireExactly(String[] args, int count, String usage) {
        if (args.length != count) throw new IllegalArgumentException("usage: " + usage);
    }
}
