package com.securityexpert.nexus.ui2.cli;

import java.io.IOException;
import java.net.URLEncoder;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

import com.securityexpert.nexus.ui2.platform.ScriptExecutionJob;

/**
 * CLI parity for Operations › Script Execution ({@code SCRIPT_EXECUTION_CONTRACT.md} sections 3.5, 3.6, 3.7
 * and Amendment 2026-11-18 in {@code PO_DECISION_RECORD_2026_11_18_SCRIPT_EXECUTION_NO_REFUSALS.md}):
 * {@code script-list}, {@code script-get}, {@code script-add <file>}, {@code script-version-add <id> <file>},
 * {@code script-set <id>}, {@code script-enable} / {@code script-disable}, {@code script-run <id>},
 * {@code script-runs <id>}, {@code script-run-show <runId>}, {@code script-output <runId>} and
 * {@code script-schedule-preview <schedule>} (the next five fires or the reason a schedule is refused; stores nothing),
 * {@code script-settings} (the output retention in days, the scheduler catch-up window and the timeout a new script
 * starts with, each with its shipped value and range) and {@code script-settings-set} with any subset of
 * {@code output_retention_days=N} (1 to 365, default 30), {@code catch_up_window_seconds=N} (60 to 3600, default and
 * ceiling 3600) and {@code default_timeout_seconds=N} (30 to 3600, default 300); security_admin; the server validates the
 * whole body and audits.
 */
final class ScriptCli {

    static final String BASE = "/api/v2/scripts";
    private static final Pattern OPAQUE = Pattern.compile("[A-Za-z0-9._:-]{1,128}");
    private static final List<String> NAMES = List.of(
            "script-list",
            "script-get",
            "script-add",
            "script-version-add",
            "script-set",
            "script-enable",
            "script-disable",
            "script-run",
            "script-runs",
            "script-run-show",
            "script-output",
            "script-schedule-preview",
            "script-settings",
            "script-settings-set");

    /** The closed list of {@code --run-as} values, the server's own allowlist (a role token, never a user name). */
    static final String RUN_AS_ROLES = String.join("|", ScriptExecutionJob.RUN_AS_ALLOWLIST);

    private final NexusSessionCli cli;

    ScriptCli(NexusSessionCli cli) {
        this.cli = cli;
    }

    static List<String> names() {
        return NAMES;
    }

    static void printUsage() {
        System.out.println("  script-list [scriptId]                         list scripts (metadata only) or one script with versions");
        System.out.println("  script-get <scriptId>                          show one script (metadata and versions, never body)");
        System.out.println("  script-add <file> [--name <name>] [--kind <kind>] [--schedule <cron>] [--enabled <true|false|on|off>]");
        System.out.println("             [--timeout <seconds>] [--egress <host:port,...|none>] [--notify <syslog|smtp|both|none>]");
        System.out.println("             [--mail-on-failure-only <true|false|on|off>] [--credential-refs <ref1,ref2,...|none>]");
        System.out.println("             [--run-as <" + RUN_AS_ROLES + ">] [--script-id <id>]");
        System.out.println("             --script-id adds a version to an existing script and takes only --kind and --credential-refs;");
        System.out.println("             set the other fields with script-set <scriptId> ...");
        System.out.println("  script-version-add <scriptId> <file> [--kind <kind>] [--credential-refs <ref1,ref2,...|none>]");
        System.out.println("             a file with an unknown extension (run.v2, backup.txt) needs --kind on script-add");
        System.out.println("  script-set <scriptId> [--schedule <cron|clear>] [--enabled <true|false|on|off>] [--timeout <seconds>]");
        System.out.println("             [--egress <host:port,...|none>] [--notify <syslog|smtp|both|none>]");
        System.out.println("             [--mail-on-failure-only <true|false|on|off>] [--credential-refs <ref1,ref2,...|none>]");
        System.out.println("             [--run-as <" + RUN_AS_ROLES + ">]");
        System.out.println("  script-enable <scriptId>                       enable a script's schedule");
        System.out.println("  script-disable <scriptId>                      disable a script's schedule");
        System.out.println("  script-run <scriptId>                          trigger an immediate script_run job");
        System.out.println("  script-runs <scriptId> [limit=<1-499>]         list recent runs for a script (newest 100 by default; the answer says truncated: true when older runs exist)");
        System.out.println("  script-run-show <runId>                        show one script run (metadata, masked output tail, notification, output audit read count)");
        System.out.println("  script-output <runId>                          download audited captured output for a run");
        System.out.println("  script-settings                                show the Script Execution settings (output retention days, catch-up window, default timeout: value, shipped value, range)");
        System.out.println("  script-settings-set [output_retention_days=<1-365>] [catch_up_window_seconds=<60-3600>] [default_timeout_seconds=<30-3600>]");
        System.out.println("             any subset, at least one: days run output is kept (30), how old a missed scheduled run may be and still start");
        System.out.println("             (3600, can only be shortened), the timeout a new script starts with (300)");
        System.out.println("  script-schedule-preview <schedule>             next five fires of a five-field cron, or why it is refused (\"\" = no schedule)");
    }

    /** @return exit code, or -1 when {@code args[0]} is not a script command */
    int run(String[] args) throws IOException, InterruptedException {
        return switch (args[0]) {
            case "script-list" -> {
                if (args.length > 2) {
                    throw new IllegalArgumentException("usage: script-list [scriptId]");
                }
                HttpResponse<byte[]> response = args.length == 2
                        ? cli.call("GET", BASE + "/" + opaque(args[1]), null)
                        : cli.call("GET", BASE, null);
                int code = NexusSessionCli.print(response);
                if (code == 0) {
                    String note = disabledScriptsLine(new String(response.body(), StandardCharsets.UTF_8));
                    if (note != null) {
                        System.out.println(note);
                    }
                }
                yield code;
            }
            case "script-get" -> {
                need(args, 2, "script-get <scriptId>");
                if (args.length > 2) {
                    throw new IllegalArgumentException("usage: script-get <scriptId>");
                }
                yield printScript(cli.call("GET", BASE + "/" + opaque(args[1]), null));
            }
            case "script-add" -> add(args);
            case "script-version-add" -> addVersion(args);
            case "script-set" -> set(args);
            case "script-enable" -> {
                need(args, 2, "script-enable <scriptId>");
                if (args.length > 2) {
                    throw new IllegalArgumentException("usage: script-enable <scriptId>");
                }
                yield printScript(cli.call("POST", BASE + "/" + opaque(args[1]) + "/enable", "{}"));
            }
            case "script-disable" -> {
                need(args, 2, "script-disable <scriptId>");
                if (args.length > 2) {
                    throw new IllegalArgumentException("usage: script-disable <scriptId>");
                }
                yield printScript(cli.call("POST", BASE + "/" + opaque(args[1]) + "/disable", "{}"));
            }
            case "script-run" -> {
                need(args, 2, "script-run <scriptId>");
                if (args.length > 2) {
                    throw new IllegalArgumentException("usage: script-run <scriptId>");
                }
                yield NexusSessionCli.print(cli.call("POST", BASE + "/" + opaque(args[1]) + "/run", "{}"));
            }
            case "script-runs" -> {
                need(args, 2, RUNS_SYNTAX);
                if (args.length > 3) {
                    throw new IllegalArgumentException(RUNS_USAGE);
                }
                String scriptId = opaque(args[1]);
                String query = args.length == 3 ? "?limit=" + runsLimit(args[2]) : "";
                yield NexusSessionCli.print(cli.call("GET", BASE + "/" + scriptId + "/runs" + query, null));
            }
            case "script-run-show" -> {
                need(args, 2, "script-run-show <runId>");
                if (args.length > 2) {
                    throw new IllegalArgumentException("usage: script-run-show <runId>");
                }
                String runId = opaque(args[1]);
                HttpResponse<byte[]> response = cli.call("GET", BASE + "/runs/" + runId, null);
                int code = NexusSessionCli.print(response);
                if (code == 0) {
                    String line = outputAuditReadsLine(new String(response.body(), StandardCharsets.UTF_8));
                    if (line != null) {
                        System.out.println(line);
                    }
                }
                yield code;
            }
            case "script-schedule-preview" -> {
                if (args.length != 2) {
                    throw new IllegalArgumentException("usage: script-schedule-preview <schedule>");
                }
                yield NexusSessionCli.print(cli.call("GET",
                        BASE + "/schedule-preview?schedule=" + URLEncoder.encode(args[1], StandardCharsets.UTF_8), null));
            }
            case "script-settings" -> {
                if (args.length != 1) {
                    throw new IllegalArgumentException("usage: script-settings");
                }
                yield NexusSessionCli.print(cli.call("GET", BASE + "/settings", null));
            }
            case "script-settings-set" -> settingsSet(args);
            case "script-output" -> {
                need(args, 2, "script-output <runId>");
                if (args.length > 2) {
                    throw new IllegalArgumentException("usage: script-output <runId>");
                }
                yield NexusSessionCli.print(cli.call("GET", BASE + "/runs/" + opaque(args[1]) + "/output", null));
            }
            default -> -1;
        };
    }

    private static final String RUNS_SYNTAX = "script-runs <scriptId> [limit=<1-499>]";
    private static final String RUNS_USAGE = "usage: " + RUNS_SYNTAX;

    /** The number of {@code limit=N}; the range and the words are the server's (INVALID_LIMIT), so a bad value sends nothing. */
    private static int runsLimit(String arg) {
        String refusal = RUNS_USAGE + " (limit must be a whole number from 1 to 499)";
        if (!arg.startsWith("limit=")) {
            throw new IllegalArgumentException(refusal);
        }
        String value = arg.substring("limit=".length());
        if (!value.matches("[0-9]{1,4}")) {
            throw new IllegalArgumentException(refusal);
        }
        int limit = Integer.parseInt(value);
        if (limit < 1 || limit > 499) {
            throw new IllegalArgumentException(refusal);
        }
        return limit;
    }

    /** The three keys of {@code script-settings-set}, in the order the body is written. */
    private static final List<String> SETTINGS_KEYS =
            List.of("output_retention_days", "catch_up_window_seconds", "default_timeout_seconds");
    private static final String SETTINGS_SET_USAGE = "usage: script-settings-set [output_retention_days=<1-365>]"
            + " [catch_up_window_seconds=<60-3600>] [default_timeout_seconds=<30-3600>] (any subset, at least one)";

    /**
     * {@code script-settings-set key=N ...}: any subset of the three keys, each a whole number sent as one; the server
     * validates the whole body, decides the ranges and answers a value above the catch-up ceiling with its closed code.
     */
    private int settingsSet(String[] args) throws IOException, InterruptedException {
        if (args.length < 2 || args.length > 1 + SETTINGS_KEYS.size()) {
            throw new IllegalArgumentException(SETTINGS_SET_USAGE);
        }
        Map<String, Integer> given = new LinkedHashMap<>();
        for (int i = 1; i < args.length; i++) {
            int eq = args[i].indexOf('=');
            String key = eq < 0 ? args[i] : args[i].substring(0, eq);
            if (eq < 0 || !SETTINGS_KEYS.contains(key)) {
                throw new IllegalArgumentException(SETTINGS_SET_USAGE);
            }
            String value = args[i].substring(eq + 1);
            if (!value.matches("-?[0-9]{1,9}")) {
                throw new IllegalArgumentException(SETTINGS_SET_USAGE + " (" + key + " is a whole number)");
            }
            if (given.put(key, Integer.parseInt(value)) != null) {
                throw new IllegalArgumentException(SETTINGS_SET_USAGE + " (" + key + " is given twice)");
            }
        }
        StringBuilder body = new StringBuilder("{");
        for (String key : SETTINGS_KEYS) {
            if (given.containsKey(key)) {
                if (body.length() > 1) {
                    body.append(',');
                }
                body.append('"').append(key).append("\":").append(given.get(key));
            }
        }
        return NexusSessionCli.print(cli.call("PUT", BASE + "/settings", body.append('}').toString()));
    }

    private static final Pattern DISABLED_SCRIPT = Pattern.compile("(?<!\\\\)\"enabled\"\\s*:\\s*false");

    private static final String DISABLED_ONE =
            "disabled: 1 script has its schedule off (next_five_fires preview does not fire)";

    /**
     * The extra line of {@code script-list}: labels disabled scripts explicitly so their {@code next_five_fires}
     * preview is not read as scheduled fires (contract 3.4 / 3.6). {@code null} when none are disabled.
     */
    static String disabledScriptsLine(String body) {
        Matcher m = DISABLED_SCRIPT.matcher(body);
        int count = 0;
        while (m.find()) {
            count++;
        }
        if (count == 0) {
            return null;
        }
        return count == 1
                ? DISABLED_ONE
                : "disabled: " + count + " scripts have their schedule off (next_five_fires preview does not fire)";
    }

    /**
     * The extra line of every command whose answer is one script ({@code script-get}, {@code script-add},
     * {@code script-version-add}, {@code script-set}, {@code script-enable}, {@code script-disable}): the same label
     * as {@link #disabledScriptsLine}, but only when the answer's own top-level {@code "enabled"} is {@code false}.
     * A {@code "enabled":false} nested in a list, an object or a string of the answer is not that script's flag, so
     * a one-script answer never says "2 scripts". {@code null} for an enabled script and for an answer with no
     * top-level {@code enabled} key.
     */
    static String disabledScriptLine(String body) {
        int depth = 0;
        int i = 0;
        int n = body.length();
        while (i < n) {
            char c = body.charAt(i);
            if (c == '"') {
                int start = ++i;
                while (i < n && body.charAt(i) != '"') {
                    i += body.charAt(i) == '\\' ? 2 : 1;
                }
                String text = body.substring(start, Math.min(i, n));
                i++;
                if (depth == 1 && "enabled".equals(text)) {
                    int j = i;
                    while (j < n && Character.isWhitespace(body.charAt(j))) {
                        j++;
                    }
                    if (j < n && body.charAt(j) == ':') {
                        j++;
                        while (j < n && Character.isWhitespace(body.charAt(j))) {
                            j++;
                        }
                        return body.startsWith("false", j) ? DISABLED_ONE : null;
                    }
                }
                continue;
            }
            if (c == '{' || c == '[') {
                depth++;
            } else if (c == '}' || c == ']') {
                depth--;
            }
            i++;
        }
        return null;
    }

    /** Prints a one-script answer, then the disabled label when that script's schedule is off. */
    private static int printScript(HttpResponse<byte[]> response) {
        int code = NexusSessionCli.print(response);
        if (code == 0) {
            String note = disabledScriptLine(new String(response.body(), StandardCharsets.UTF_8));
            if (note != null) {
                System.out.println(note);
            }
        }
        return code;
    }

    private static final Pattern OUTPUT_AUDIT_READS = Pattern.compile(
            "\"output_audit_reads\"\\s*:\\s*(null|\\{[^{}]*})");
    private static final Pattern OUTPUT_AUDIT_COUNT = Pattern.compile("\"count\"\\s*:\\s*(\\d+)");
    private static final Pattern OUTPUT_AUDIT_LAST = Pattern.compile("\"last_at\"\\s*:\\s*\"([^\"]*)\"");

    /**
     * The extra line of {@code script-run-show}: how many output audit rows existed before this read. {@code null}
     * when the answer carries no {@code output_audit_reads} key (a caller who may not read output); {@code UNKNOWN}
     * when the server could not read the count.
     */
    static String outputAuditReadsLine(String body) {
        Matcher key = OUTPUT_AUDIT_READS.matcher(body);
        if (!key.find()) {
            return null;
        }
        String prefix = "output audit reads before this one: ";
        Matcher count = OUTPUT_AUDIT_COUNT.matcher(key.group(1));
        if (!count.find()) {
            return prefix + "UNKNOWN";
        }
        Matcher last = OUTPUT_AUDIT_LAST.matcher(key.group(1));
        return prefix + count.group(1) + " (last " + (last.find() ? last.group(1) : "none") + ")";
    }

    /** The flags of {@code script-add} that belong to a new script, not to a new version of an existing one. */
    private static final List<String> NEW_SCRIPT_ONLY_FLAGS = List.of("--name", "--schedule", "--enabled", "--timeout",
            "--egress", "--notify", "--mail-on-failure-only", "--run-as");

    private int add(String[] args) throws IOException, InterruptedException {
        String usage = "script-add <file> [--name <name>] [--kind <kind>] [--schedule <cron>] "
                + "[--enabled <true|false|on|off>] [--timeout <seconds>] [--egress <host:port,...|none>] "
                + "[--notify <syslog|smtp|both|none>] [--mail-on-failure-only <true|false|on|off>] "
                + "[--credential-refs <ref1,ref2,...|none>] [--run-as <" + RUN_AS_ROLES + ">] [--script-id <id>]";
        need(args, 2, usage);
        Path file = Path.of(args[1]);
        if (!Files.isRegularFile(file)) {
            throw new IllegalArgumentException("usage: no such script file: " + file);
        }
        String name = null;
        String kind = null;
        String schedule = null;
        Boolean enabled = null;
        Integer timeout = null;
        List<String> egress = null;
        List<String> credentialRefs = null;
        String notify = null;
        Boolean mailOnFailureOnly = null;
        String runAs = null;
        String scriptId = null;
        // The flags given that a new version cannot carry (--script-id uploads a version: file, kind, credential refs).
        List<String> notAppliedWithScriptId = new ArrayList<>();

        for (int i = 2; i < args.length; i++) {
            if (NEW_SCRIPT_ONLY_FLAGS.contains(args[i]) && !notAppliedWithScriptId.contains(args[i])) {
                notAppliedWithScriptId.add(args[i]);
            }
            switch (args[i]) {
                case "--name" -> name = value(args, ++i, usage);
                case "--kind" -> kind = value(args, ++i, usage);
                case "--schedule" -> schedule = value(args, ++i, usage);
                case "--enabled" -> enabled = parseBooleanFlag(value(args, ++i, usage), usage);
                case "--timeout" -> timeout = parsePositiveInt(value(args, ++i, usage), usage);
                case "--egress" -> egress = parseCsvOrNone(value(args, ++i, usage));
                case "--credential-refs" -> credentialRefs = parseCsvOrNone(value(args, ++i, usage));
                case "--notify" -> notify = value(args, ++i, usage);
                case "--mail-on-failure-only" -> mailOnFailureOnly = parseBooleanFlag(value(args, ++i, usage), usage);
                case "--run-as" -> runAs = value(args, ++i, usage);
                case "--script-id" -> scriptId = opaque(value(args, ++i, usage));
                default -> throw new IllegalArgumentException("usage: " + usage);
            }
        }
        if (scriptId != null && !notAppliedWithScriptId.isEmpty()) {
            throw new IllegalArgumentException("usage: script-add --script-id " + scriptId
                    + " adds a new version of an existing script, and a new version carries only the file, --kind and"
                    + " --credential-refs; " + String.join(" ", notAppliedWithScriptId) + " would not be applied."
                    + " Nothing was sent. Set them with: script-set " + scriptId + " "
                    + String.join(" ", notAppliedWithScriptId) + " ...");
        }

        byte[] bytes = Files.readAllBytes(file);
        String base64 = Base64.getEncoder().encodeToString(bytes);
        String fileName = file.getFileName().toString();

        if (scriptId != null) {
            StringBuilder body = new StringBuilder("{\"file_name\":").append(quote(fileName))
                    .append(",\"content_base64\":").append(quote(base64));
            if (kind != null) body.append(",\"kind\":").append(quote(kind));
            if (credentialRefs != null) body.append(",\"credential_refs\":").append(jsonArray(credentialRefs));
            body.append('}');
            return printScript(cli.call("POST", BASE + "/" + scriptId + "/versions", body.toString()));
        }

        StringBuilder body = new StringBuilder("{\"file_name\":").append(quote(fileName))
                .append(",\"content_base64\":").append(quote(base64));
        if (name != null) body.append(",\"name\":").append(quote(name));
        if (kind != null) body.append(",\"kind\":").append(quote(kind));
        if (schedule != null) body.append(",\"schedule\":").append(quote(schedule));
        if (enabled != null) body.append(",\"enabled\":").append(enabled);
        if (timeout != null) body.append(",\"timeout_s\":").append(timeout);
        if (egress != null) body.append(",\"egress\":").append(jsonArray(egress));
        if (credentialRefs != null) body.append(",\"credential_refs\":").append(jsonArray(credentialRefs));
        if (notify != null) body.append(",\"notify\":").append(quote(notify));
        if (mailOnFailureOnly != null) body.append(",\"notify_mail_on_failure_only\":").append(mailOnFailureOnly);
        if (runAs != null) body.append(",\"run_as\":").append(quote(runAs));
        body.append('}');
        return printScript(cli.call("POST", BASE, body.toString()));
    }

    private int addVersion(String[] args) throws IOException, InterruptedException {
        String usage = "script-version-add <scriptId> <file> [--kind <kind>] [--credential-refs <ref1,ref2,...|none>]";
        need(args, 3, usage);
        String scriptId = opaque(args[1]);
        Path file = Path.of(args[2]);
        if (!Files.isRegularFile(file)) {
            throw new IllegalArgumentException("usage: no such script file: " + file);
        }
        String kind = null;
        List<String> credentialRefs = null;
        for (int i = 3; i < args.length; i++) {
            switch (args[i]) {
                case "--kind" -> kind = value(args, ++i, usage);
                case "--credential-refs" -> credentialRefs = parseCsvOrNone(value(args, ++i, usage));
                default -> throw new IllegalArgumentException("usage: " + usage);
            }
        }
        String base64 = Base64.getEncoder().encodeToString(Files.readAllBytes(file));
        StringBuilder body = new StringBuilder("{\"file_name\":").append(quote(file.getFileName().toString()))
                .append(",\"content_base64\":").append(quote(base64));
        if (kind != null) body.append(",\"kind\":").append(quote(kind));
        if (credentialRefs != null) body.append(",\"credential_refs\":").append(jsonArray(credentialRefs));
        body.append('}');
        return printScript(cli.call("POST", BASE + "/" + scriptId + "/versions", body.toString()));
    }

    private int set(String[] args) throws IOException, InterruptedException {
        String usage = "script-set <scriptId> [--schedule <cron|clear>] [--enabled <true|false|on|off>] "
                + "[--timeout <seconds>] [--egress <host:port,...|none>] [--notify <syslog|smtp|both|none>] "
                + "[--mail-on-failure-only <true|false|on|off>] [--credential-refs <ref1,ref2,...|none>] "
                + "[--run-as <" + RUN_AS_ROLES + ">]";
        need(args, 3, usage);
        String scriptId = opaque(args[1]);
        String schedule = null;
        boolean clearSchedule = false;
        Boolean enabled = null;
        Integer timeout = null;
        List<String> egress = null;
        List<String> credentialRefs = null;
        String notify = null;
        Boolean mailOnFailureOnly = null;
        String runAs = null;
        int fieldsSet = 0;

        for (int i = 2; i < args.length; i++) {
            switch (args[i]) {
                case "--schedule" -> {
                    String raw = value(args, ++i, usage);
                    if ("clear".equalsIgnoreCase(raw) || "none".equalsIgnoreCase(raw) || raw.isBlank()) {
                        clearSchedule = true;
                    } else {
                        schedule = raw;
                    }
                    fieldsSet++;
                }
                case "--enabled" -> {
                    enabled = parseBooleanFlag(value(args, ++i, usage), usage);
                    fieldsSet++;
                }
                case "--timeout" -> {
                    timeout = parsePositiveInt(value(args, ++i, usage), usage);
                    fieldsSet++;
                }
                case "--egress" -> {
                    egress = parseCsvOrNone(value(args, ++i, usage));
                    fieldsSet++;
                }
                case "--credential-refs" -> {
                    credentialRefs = parseCsvOrNone(value(args, ++i, usage));
                    fieldsSet++;
                }
                case "--notify" -> {
                    notify = value(args, ++i, usage);
                    fieldsSet++;
                }
                case "--mail-on-failure-only" -> {
                    mailOnFailureOnly = parseBooleanFlag(value(args, ++i, usage), usage);
                    fieldsSet++;
                }
                case "--run-as" -> {
                    runAs = value(args, ++i, usage);
                    fieldsSet++;
                }
                default -> throw new IllegalArgumentException("usage: " + usage);
            }
        }
        if (fieldsSet == 0) {
            throw new IllegalArgumentException("usage: " + usage);
        }

        List<String> entries = new ArrayList<>();
        if (clearSchedule) {
            entries.add("\"clear_schedule\":true");
        } else if (schedule != null) {
            entries.add("\"schedule\":" + quote(schedule));
        }
        if (enabled != null) {
            entries.add("\"enabled\":" + enabled);
        }
        if (timeout != null) {
            entries.add("\"timeout_s\":" + timeout);
        }
        if (egress != null) {
            entries.add("\"egress\":" + jsonArray(egress));
        }
        if (credentialRefs != null) {
            entries.add("\"credential_refs\":" + jsonArray(credentialRefs));
        }
        if (notify != null) {
            entries.add("\"notify\":" + quote(notify));
        }
        if (mailOnFailureOnly != null) {
            entries.add("\"notify_mail_on_failure_only\":" + mailOnFailureOnly);
        }
        if (runAs != null) {
            entries.add("\"run_as\":" + quote(runAs));
        }

        String body = "{" + String.join(",", entries) + "}";
        return printScript(cli.call("PATCH", BASE + "/" + scriptId, body));
    }

    private static void need(String[] args, int count, String usage) {
        if (args.length < count) {
            throw new IllegalArgumentException("usage: " + usage);
        }
    }

    private static String value(String[] args, int index, String usage) {
        if (index >= args.length) {
            throw new IllegalArgumentException("usage: " + usage);
        }
        return args[index];
    }

    private static String opaque(String value) {
        if (value == null || !OPAQUE.matcher(value).matches()) {
            throw new IllegalArgumentException("usage: identifiers are opaque ids, got: " + value);
        }
        return value;
    }

    private static boolean parseBooleanFlag(String raw, String usage) {
        String lower = raw.strip().toLowerCase(Locale.ROOT);
        return switch (lower) {
            case "true", "on", "1", "yes" -> true;
            case "false", "off", "0", "no" -> false;
            default -> throw new IllegalArgumentException("usage: " + usage);
        };
    }

    private static int parsePositiveInt(String raw, String usage) {
        try {
            int parsed = Integer.parseInt(raw.strip());
            if (parsed <= 0) {
                throw new IllegalArgumentException("usage: " + usage);
            }
            return parsed;
        } catch (NumberFormatException e) {
            throw new IllegalArgumentException("usage: " + usage);
        }
    }

    private static List<String> parseCsvOrNone(String raw) {
        String trimmed = raw.strip();
        if (trimmed.isEmpty() || "none".equalsIgnoreCase(trimmed) || "clear".equalsIgnoreCase(trimmed) || "-".equals(trimmed)) {
            return List.of();
        }
        List<String> out = new ArrayList<>();
        for (String item : trimmed.split(",")) {
            if (!item.isBlank()) {
                out.add(item.strip());
            }
        }
        return List.copyOf(out);
    }

    private static String jsonArray(List<String> values) {
        StringBuilder sb = new StringBuilder("[");
        for (int i = 0; i < values.size(); i++) {
            if (i > 0) sb.append(',');
            sb.append(quote(values.get(i)));
        }
        return sb.append(']').toString();
    }

    private static String quote(String value) {
        return NexusSessionCli.json(Map.of("v", value)).replaceFirst("^\\{\"v\":", "").replaceFirst("}$", "");
    }
}
