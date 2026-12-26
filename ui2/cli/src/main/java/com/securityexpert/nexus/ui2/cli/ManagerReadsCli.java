package com.securityexpert.nexus.ui2.cli;

import java.io.IOException;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * CLI parity for the manager reads switch ({@code ManagerReadsController}; standing directive
 * {@code cli_parity_for_every_ui_action}): the state, and pause and resume of one manager or all of them, on the same routes
 * as the screen. The server owns every check (role, a 404 {@code NOT_A_MANAGEMENT_SERVER}, the reason's length); the CLI
 * prints its answer. A write needs {@code --yes}; without it the command prints what it would send and makes no call.
 */
final class ManagerReadsCli {

    static final String USAGE_STATE = "manager-reads";
    static final String USAGE_PAUSE = "manager-reads-pause <deviceId|all> <reason> [--keep-running] --yes";
    static final String USAGE_RESUME = "manager-reads-resume <deviceId|all> --yes";

    private static final List<String> NAMES = List.of("manager-reads", "manager-reads-pause", "manager-reads-resume");
    private static final String PATH = "/api/v2/manager-reads";

    private final NexusSessionCli cli;

    ManagerReadsCli(NexusSessionCli cli) {
        this.cli = cli;
    }

    /** Command names, for the collision tests. */
    static List<String> names() {
        return NAMES;
    }

    static void printUsage() {
        System.out.println("  " + USAGE_STATE + "                                  managers whose reads are paused: since, by whom and why (GET " + PATH + ")");
        System.out.println("  " + USAGE_PAUSE);
        System.out.println("                                                 stop every read of one manager, or of all; its open jobs are cancelled unless --keep-running;");
        System.out.println("                                                 the reason is 5 to 500 characters; security_admin or operation_admin (audited)");
        System.out.println("  " + USAGE_RESUME + "          start the reads again; no other switch is touched; security_admin or operation_admin (audited)");
    }

    /** @return exit code, or -1 when {@code args[0]} is not a manager reads command */
    int run(String[] args) throws IOException, InterruptedException {
        if (!NAMES.contains(args[0])) return -1;
        List<String> rest = new java.util.ArrayList<>(List.of(args).subList(1, args.length));
        if ("manager-reads".equals(args[0])) {
            if (!rest.isEmpty()) throw new IllegalArgumentException("usage: " + USAGE_STATE);
            return NexusSessionCli.print(cli.call("GET", PATH, null));
        }
        boolean pause = "manager-reads-pause".equals(args[0]);
        String usage = "usage: " + (pause ? USAGE_PAUSE : USAGE_RESUME);
        boolean confirmed = rest.remove("--yes");
        boolean keepRunning = pause && rest.remove("--keep-running");
        if (rest.size() != (pause ? 2 : 1) || rest.stream().anyMatch(String::isBlank)
                || rest.stream().anyMatch(a -> a.startsWith("--"))) {
            throw new IllegalArgumentException(usage);
        }
        Map<String, Object> body = new LinkedHashMap<>();
        if ("all".equals(rest.get(0))) {
            body.put("all", true);
        } else {
            body.put("device_id", rest.get(0));
        }
        if (pause) {
            body.put("reason", rest.get(1));
            body.put("cancel_running", !keepRunning);
        }
        String path = PATH + (pause ? "/pause" : "/resume");
        if (!confirmed) {
            System.out.println("DRY RUN: would send POST " + path + " " + NexusSessionCli.json(body));
            System.err.println("nothing was sent; repeat the command with --yes to " + (pause ? "pause" : "resume") + " the reads");
            return 2;
        }
        return NexusSessionCli.print(cli.call("POST", path, NexusSessionCli.json(body)));
    }
}
