package com.securityexpert.nexus.ui2.cli;

import java.io.IOException;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * CLI parity for the Management server tree ({@code ManagementTreeController}; standing directive
 * {@code cli_parity_for_every_ui_action}): the read of what a management server manages and the acknowledge or un-acknowledge of
 * one item, on the same routes as the screen. The server owns every check (a 404 {@code NOT_A_MANAGEMENT_SERVER} or
 * {@code UNKNOWN_ITEM}, the reason, the role); the CLI prints its answer. The write needs {@code --yes}; without it the command
 * prints what it would send and makes no call.
 */
final class ManagementTreeCli {

    static final String USAGE_TREE = "management-tree <deviceId>";
    static final String USAGE_ACK = "management-tree-ack <deviceId> <token> <yes|no> <reason> --yes";

    private static final List<String> NAMES = List.of("management-tree", "management-tree-ack");

    private final NexusSessionCli cli;

    ManagementTreeCli(NexusSessionCli cli) {
        this.cli = cli;
    }

    /** Command names, for the collision tests. */
    static List<String> names() {
        return NAMES;
    }

    static void printUsage() {
        System.out.println("  " + USAGE_TREE + "               Management server tree: what the server manages (GET /devices/{deviceId}/management-tree; a 404 NOT_A_MANAGEMENT_SERVER is the server's answer)");
        System.out.println("  " + USAGE_ACK);
        System.out.println("                                                 Management server tree: acknowledge (yes) or un-acknowledge (no) one item by its token;");
        System.out.println("                                                 a reason is required; without --yes the command prints what it would send and sends nothing");
    }

    /** @return exit code, or -1 when {@code args[0]} is not a management tree command */
    int run(String[] args) throws IOException, InterruptedException {
        if (!NAMES.contains(args[0])) return -1;
        if ("management-tree".equals(args[0])) {
            if (args.length != 2 || args[1].isBlank()) throw new IllegalArgumentException("usage: " + USAGE_TREE);
            return NexusSessionCli.print(cli.call("GET", "/devices/" + encode(args[1]) + "/management-tree", null));
        }
        // management-tree-ack <deviceId> <token> <yes|no> <reason> [--yes]
        boolean confirmed = args.length == 6 && "--yes".equals(args[5]);
        if (args.length != 5 && !confirmed) throw new IllegalArgumentException("usage: " + USAGE_ACK);
        if (args[1].isBlank() || args[2].isBlank() || args[4].isBlank()) throw new IllegalArgumentException("usage: " + USAGE_ACK);
        boolean acknowledge = switch (args[3]) {
            case "yes" -> true;
            case "no" -> false;
            default -> throw new IllegalArgumentException("usage: " + USAGE_ACK);
        };
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("token", args[2]);
        body.put("acknowledge", acknowledge);
        body.put("reason", args[4]);
        String path = "/devices/" + encode(args[1]) + "/management-tree/acknowledge";
        if (!confirmed) {
            System.out.println("DRY RUN: would send POST " + path + " " + NexusSessionCli.json(body));
            System.err.println("nothing was sent; repeat the command with --yes to acknowledge or un-acknowledge the item");
            return 2;
        }
        return NexusSessionCli.print(cli.call("POST", path, NexusSessionCli.json(body)));
    }

    private static String encode(String value) {
        return URLEncoder.encode(value, StandardCharsets.UTF_8).replace("+", "%20");
    }
}
