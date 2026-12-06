package com.securityexpert.nexus.ui2.cli;

import java.io.IOException;

/**
 * CLI parity for the Log detection pipeline panel (standing directive {@code cli_parity_for_every_ui_action}): the same
 * read-only call the screen makes ({@code system_log_read}; counts only). The server's body is printed unchanged.
 */
final class LogPipelineCli {

    static final String USAGE = "log-pipeline";

    private final NexusSessionCli cli;

    LogPipelineCli(NexusSessionCli cli) {
        this.cli = cli;
    }

    static void printUsage() {
        System.out.println("  " + USAGE + "                                   the Log detection pipeline panel: where the system-log lines are in the detection stages (counts only)");
    }

    /** @return exit code, or -1 when {@code args[0]} is not this class's command */
    int run(String[] args) throws IOException, InterruptedException {
        if (!USAGE.equals(args[0])) return -1;
        if (args.length != 1) throw new IllegalArgumentException("usage: " + USAGE);
        return NexusSessionCli.print(cli.call("GET", "/api/v2/log-findings/pipeline", null));
    }
}
