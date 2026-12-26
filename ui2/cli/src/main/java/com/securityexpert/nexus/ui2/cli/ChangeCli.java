package com.securityexpert.nexus.ui2.cli;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.List;
import java.util.stream.Collectors;

/**
 * CLI parity for the change module ({@code RuleListController}; standing directive {@code cli_parity_for_every_ui_action}):
 * {@code rule-list-resolve <file> [candidateId]} sends the file's lines (one rule UID, rule name or {@code #number} per line)
 * and prints the server's answer verbatim, so the server's aiview projection is the CLI's output. Read-only: nothing is
 * stored and no device is contacted. The server owns every limit and check.
 *
 * <p>{@code rule-jobs}, {@code rule-job-show}, {@code rule-job-create}, {@code rule-job-change}, {@code rule-job-tick} and
 * {@code rule-job-cancel} are the rule change job routes; a request body is a JSON file sent as it is. The workbook export
 * stays with the screen.
 */
final class ChangeCli {

    static final String USAGE = "rule-list-resolve <file> [candidateId]";
    static final String PATH = "/api/v2/change/rule-lists/resolve";

    static final String JOBS = "/api/v2/change/rule-jobs";

    private static final List<String> NAMES = List.of("rule-list-resolve", "rule-jobs", "rule-job-show", "rule-job-create",
            "rule-job-change", "rule-job-tick", "rule-job-cancel");

    private final NexusSessionCli cli;

    ChangeCli(NexusSessionCli cli) {
        this.cli = cli;
    }

    /** Command names, for the collision tests. */
    static List<String> names() {
        return NAMES;
    }

    static void printUsage() {
        System.out.println("  " + USAGE + "          which policy a list of rule UIDs or names belongs to (file: one per line;");
        System.out.println("                                                 '#12' with a candidateId); security_admin or operation_admin");
        System.out.println("  rule-jobs | rule-job-show <jobId>              rule change jobs, as checked");
        System.out.println("  rule-job-create <file.json>                    keep a checked list as a job (no device is contacted)");
        System.out.println("  rule-job-change <jobId> <file.json>            change its list or settings");
        System.out.println("  rule-job-tick <jobId> <warningClass> <on|off>  take rules of one warning class in or out");
        System.out.println("  rule-job-cancel <jobId>                        cancel the job");
    }

    /** @return exit code, or -1 when {@code args[0]} is not a change command */
    int run(String[] args) throws IOException, InterruptedException {
        if (!NAMES.contains(args[0])) return -1;
        if (!"rule-list-resolve".equals(args[0])) return job(args);
        if (args.length < 2 || args.length > 3) throw new IllegalArgumentException("usage: " + USAGE);
        Path file = Path.of(args[1]);
        if (!Files.isRegularFile(file)) throw new IllegalArgumentException("usage: no such file: " + file);
        List<String> lines = Files.readString(file, StandardCharsets.UTF_8).replace("\uFEFF", "").lines().toList();
        String array = lines.stream().map(line -> "\"" + NexusSessionCli.escape(line) + "\"")
                .collect(Collectors.joining(",", "[", "]"));
        String candidate = args.length == 3 ? ",\"candidateId\":\"" + NexusSessionCli.escape(args[2]) + "\"" : "";
        return NexusSessionCli.print(cli.call("POST", PATH, "{\"lines\":" + array + candidate + "}"));
    }

    private int job(String[] args) throws IOException, InterruptedException {
        return switch (args[0]) {
            case "rule-jobs" -> NexusSessionCli.print(cli.call("GET", JOBS, null));
            case "rule-job-show" -> NexusSessionCli.print(cli.call("GET", JOBS + "/" + id(args, 2), null));
            case "rule-job-create" -> {
                if (args.length != 2) throw new IllegalArgumentException("usage: rule-job-create <file.json>");
                yield NexusSessionCli.print(cli.call("POST", JOBS, body(args[1])));
            }
            case "rule-job-change" -> NexusSessionCli.print(cli.call("PUT", JOBS + "/" + id(args, 3), body(args[2])));
            case "rule-job-tick" -> {
                String job = id(args, 4);
                if (!"on".equals(args[3]) && !"off".equals(args[3])) throw new IllegalArgumentException("usage: on or off");
                yield NexusSessionCli.print(cli.call("POST", JOBS + "/" + job + "/ticks", "{\"warningClass\":\""
                        + NexusSessionCli.escape(args[2]) + "\",\"ticked\":" + "on".equals(args[3]) + "}"));
            }
            default -> NexusSessionCli.print(cli.call("POST", JOBS + "/" + id(args, 2) + "/cancel", "{}"));
        };
    }

    private static String id(String[] args, int length) {
        if (args.length != length || !args[1].matches("[0-9a-fA-F-]{36}")) {
            throw new IllegalArgumentException("usage: " + args[0] + " <jobId> ...");
        }
        return args[1];
    }

    private static String body(String file) throws IOException {
        Path path = Path.of(file);
        if (!Files.isRegularFile(path)) throw new IllegalArgumentException("usage: no such file: " + path);
        return Files.readString(path, StandardCharsets.UTF_8);
    }
}
