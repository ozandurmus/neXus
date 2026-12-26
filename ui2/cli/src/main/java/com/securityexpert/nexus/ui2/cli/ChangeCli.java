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
 */
final class ChangeCli {

    static final String USAGE = "rule-list-resolve <file> [candidateId]";
    static final String PATH = "/api/v2/change/rule-lists/resolve";

    private static final List<String> NAMES = List.of("rule-list-resolve");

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
    }

    /** @return exit code, or -1 when {@code args[0]} is not a change command */
    int run(String[] args) throws IOException, InterruptedException {
        if (!NAMES.contains(args[0])) return -1;
        if (args.length < 2 || args.length > 3) throw new IllegalArgumentException("usage: " + USAGE);
        Path file = Path.of(args[1]);
        if (!Files.isRegularFile(file)) throw new IllegalArgumentException("usage: no such file: " + file);
        List<String> lines = Files.readString(file, StandardCharsets.UTF_8).replace("\uFEFF", "").lines().toList();
        String array = lines.stream().map(line -> "\"" + NexusSessionCli.escape(line) + "\"")
                .collect(Collectors.joining(",", "[", "]"));
        String candidate = args.length == 3 ? ",\"candidateId\":\"" + NexusSessionCli.escape(args[2]) + "\"" : "";
        return NexusSessionCli.print(cli.call("POST", PATH, "{\"lines\":" + array + candidate + "}"));
    }
}
