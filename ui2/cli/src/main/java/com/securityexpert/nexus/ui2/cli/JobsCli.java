package com.securityexpert.nexus.ui2.cli;

import java.io.IOException;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * CLI parity for the Jobs screen calls that had no named command (standing directive {@code cli_parity_for_every_ui_action},
 * NEXUS_CLI.md): the header counts and filter facets, and the reconcile of an OUTCOME_UNKNOWN job. Each command makes the
 * same HTTP call the screen makes, with the stored session cookie and CSRF token. The server owns every check (the
 * {@code security_admin} role, an unknown job, a job that is not OUTCOME_UNKNOWN); the CLI prints its answer. The evidence
 * is operator text and is sent as typed (the server strips it). The write needs {@code --yes}; without it the command prints
 * what it would send and makes no call.
 */
final class JobsCli {

    static final String RECONCILE_USAGE = "job-reconcile <jobId> <success|failure|still-unknown> <evidence> --yes";
    static final String STATS_USAGE = "jobs-stats";
    static final String FACETS_USAGE = "jobs-facets";
    private static final String YES = "--yes";

    private final NexusSessionCli cli;

    JobsCli(NexusSessionCli cli) {
        this.cli = cli;
    }

    static void printUsage() {
        System.out.println("  " + STATS_USAGE + " | " + FACETS_USAGE + "                      the Jobs screen header counts; the state, type and device filter facets");
        System.out.println("  " + RECONCILE_USAGE);
        System.out.println("                                                 security_admin: close an OUTCOME_UNKNOWN job with the outcome the operator verified on the device and an");
        System.out.println("                                                 evidence line (audited). Without --yes it prints what it would send and sends nothing (exit 2)");
    }

    /** @return exit code, or -1 when {@code args[0]} is not a jobs command */
    int run(String[] args) throws IOException, InterruptedException {
        switch (args[0]) {
            case "jobs-stats":
                noArguments(args, STATS_USAGE);
                return NexusSessionCli.print(cli.call("GET", "/api/v2/jobs/stats", null));
            case "jobs-facets":
                noArguments(args, FACETS_USAGE);
                return NexusSessionCli.print(cli.call("GET", "/api/v2/jobs/facets", null));
            case "job-reconcile":
                return reconcile(args);
            default:
                return -1;
        }
    }

    private static void noArguments(String[] args, String usage) {
        if (args.length != 1) throw new IllegalArgumentException("usage: " + usage);
    }

    private int reconcile(String[] args) throws IOException, InterruptedException {
        boolean yes = args.length > 1 && YES.equals(args[args.length - 1]);
        int positional = yes ? args.length - 2 : args.length - 1;
        if (positional != 3) throw new IllegalArgumentException("usage: " + RECONCILE_USAGE);
        String jobId = args[1];
        String evidence = args[3];
        if (jobId.isBlank() || YES.equals(jobId) || YES.equals(args[2])) throw new IllegalArgumentException("usage: " + RECONCILE_USAGE);
        String outcome = switch (args[2]) {
            case "success" -> "RECONCILED_SUCCESS";
            case "failure" -> "RECONCILED_FAILURE";
            case "still-unknown" -> "RECONCILED_STILL_UNKNOWN";
            default -> throw new IllegalArgumentException("usage: " + RECONCILE_USAGE);
        };
        if (evidence.isBlank() || YES.equals(evidence)) throw new IllegalArgumentException("usage: the evidence text is required and must not be blank; " + RECONCILE_USAGE);
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("outcome", outcome);
        body.put("evidence", evidence);
        String path = "/api/v2/jobs/" + URLEncoder.encode(jobId, StandardCharsets.UTF_8) + "/reconcile";
        if (!yes) {
            System.out.println("DRY RUN, nothing was sent. Would send: POST " + path + " " + NexusSessionCli.json(body));
            System.out.println("Repeat the command with --yes to record the reconciliation.");
            return 2;
        }
        return NexusSessionCli.print(cli.call("POST", path, NexusSessionCli.json(body)));
    }
}
