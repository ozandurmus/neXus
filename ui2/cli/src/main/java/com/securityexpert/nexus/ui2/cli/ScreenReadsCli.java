package com.securityexpert.nexus.ui2.cli;

import java.io.IOException;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.List;

/**
 * CLI parity for two single reads (standing directive {@code cli_parity_for_every_ui_action}): the Cluster member differences
 * panel ({@code ClusterMemberDiffController}) and the Job window ({@code JobWindowController}). Same routes as the screens;
 * the CLI prints the server's body unchanged. MEMBER_SPECIFIC differences are a review signal, not a fault, and the CLI adds no
 * verdict of its own; it never computes whether a job window is open.
 */
final class ScreenReadsCli {

    static final String USAGE_MEMBER_DIFF = "cluster-member-diff <clusterMemberRef>";
    static final String USAGE_JOB_WINDOW = "job-window";

    private static final List<String> NAMES = List.of("cluster-member-diff", "job-window");

    private final NexusSessionCli cli;

    ScreenReadsCli(NexusSessionCli cli) {
        this.cli = cli;
    }

    /** Command names, for the collision tests. */
    static List<String> names() {
        return NAMES;
    }

    static void printUsage() {
        System.out.println("  " + USAGE_MEMBER_DIFF + "   Cluster member differences (GET /clusters/{clusterMemberRef}/member-diff; the server's answer, printed unchanged)");
        System.out.println("  " + USAGE_JOB_WINDOW + "                                 Job window (GET /api/v2/job-window; the server's body, the CLI never computes whether a window is open)");
    }

    /** @return exit code, or -1 when {@code args[0]} is not one of these commands */
    int run(String[] args) throws IOException, InterruptedException {
        if (!NAMES.contains(args[0])) return -1;
        if ("job-window".equals(args[0])) {
            if (args.length != 1) throw new IllegalArgumentException("usage: " + USAGE_JOB_WINDOW);
            return NexusSessionCli.print(cli.call("GET", "/api/v2/job-window", null));
        }
        if (args.length != 2 || args[1].isBlank()) throw new IllegalArgumentException("usage: " + USAGE_MEMBER_DIFF);
        String ref = URLEncoder.encode(args[1], StandardCharsets.UTF_8).replace("+", "%20");
        return NexusSessionCli.print(cli.call("GET", "/clusters/" + ref + "/member-diff", null));
    }
}
