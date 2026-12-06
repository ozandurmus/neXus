package com.securityexpert.nexus.ui2.cli;

import java.io.IOException;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.List;

/**
 * CLI parity for three read-only platform screens (standing directive {@code cli_parity_for_every_ui_action}): Overview, the
 * global Search box and the latest security scan summary. Each makes the one GET the screen makes and prints the server body
 * unchanged; the server owns every role check and masking.
 */
final class PlatformReadCli {

    static final String USAGE_OVERVIEW = "overview";
    static final String USAGE_SEARCH = "search <query> [limit] [group] [offset]";
    static final String USAGE_SCAN = "security-scan-summary";
    static final List<String> GROUPS = List.of("interfaces", "routes", "policy_objects");
    private static final int DEFAULT_LIMIT = 20;

    private final NexusSessionCli cli;

    PlatformReadCli(NexusSessionCli cli) {
        this.cli = cli;
    }

    /** Percent-encoding of one path segment or query value (a space is {@code %20}, as the screen's encodeURIComponent). */
    static String encode(String value) {
        return URLEncoder.encode(value, StandardCharsets.UTF_8).replace("+", "%20");
    }

    static void printUsage() {
        System.out.println("  " + USAGE_OVERVIEW + "                                       Overview screen (GET /api/v2/overview)");
        System.out.println("  " + USAGE_SEARCH + "     global search (limit default " + DEFAULT_LIMIT + "; group is "
                + String.join(", ", GROUPS) + ", with an optional offset)");
        System.out.println("  " + USAGE_SCAN + "                        the latest daily security scan summary");
    }

    /** @return exit code, or -1 when {@code args[0]} is not one of these commands */
    int run(String[] args) throws IOException, InterruptedException {
        switch (args[0]) {
            case "overview" -> {
                if (args.length != 1) throw new IllegalArgumentException("usage: " + USAGE_OVERVIEW);
                return NexusSessionCli.print(cli.call("GET", "/api/v2/overview", null));
            }
            case "security-scan-summary" -> {
                if (args.length != 1) throw new IllegalArgumentException("usage: " + USAGE_SCAN);
                return NexusSessionCli.print(cli.call("GET", "/api/v2/security/scan-summary/latest", null));
            }
            case "search" -> {
                return search(args);
            }
            default -> {
                return -1;
            }
        }
    }

    private int search(String[] args) throws IOException, InterruptedException {
        String usage = "usage: " + USAGE_SEARCH;
        if (args.length < 2 || args.length > 5 || args[1].isBlank()) throw new IllegalArgumentException(usage);
        int limit = DEFAULT_LIMIT;
        if (args.length >= 3) limit = number(args[2], usage);
        if (limit < 1) throw new IllegalArgumentException(usage);
        String path = "/api/v2/search?q=" + encode(args[1]) + "&limit=" + limit;
        if (args.length >= 4) {
            if (!GROUPS.contains(args[3])) throw new IllegalArgumentException(usage);
            int offset = args.length == 5 ? number(args[4], usage) : 0;
            path += "&group=" + args[3] + "&offset=" + offset;
        }
        return NexusSessionCli.print(cli.call("GET", path, null));
    }

    private static int number(String value, String usage) {
        if (!value.matches("[0-9]{1,6}")) throw new IllegalArgumentException(usage);
        return Integer.parseInt(value);
    }
}
