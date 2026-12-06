package com.securityexpert.nexus.ui2.cli;

import java.io.IOException;

/**
 * CLI parity for the Cancel button on a job (standing directive {@code cli_parity_for_every_ui_action}): the same
 * {@code POST /api/v2/jobs/{id}/cancel} the screen makes. The server owns every check (role, a job that is no longer
 * cancellable answers 409 {@code JOB_NOT_CANCELLABLE}); the CLI prints its answer. The write needs {@code --yes}.
 */
final class JobCancelCli {

    static final String USAGE = "job-cancel <jobId> --yes";

    private final NexusSessionCli cli;

    JobCancelCli(NexusSessionCli cli) {
        this.cli = cli;
    }

    static void printUsage() {
        System.out.println("  " + USAGE + "                           request cancellation of a job (the Cancel button; the server says whether it was cancellable)");
    }

    /** @return exit code, or -1 when {@code args[0]} is not {@code job-cancel} */
    int run(String[] args) throws IOException, InterruptedException {
        if (!"job-cancel".equals(args[0])) return -1;
        if (args.length != 3 || !"--yes".equals(args[2]) || args[1].isBlank()) throw new IllegalArgumentException("usage: " + USAGE);
        return NexusSessionCli.print(cli.call("POST", "/api/v2/jobs/" + PlatformReadCli.encode(args[1]) + "/cancel", null));
    }
}
