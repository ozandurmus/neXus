package com.securityexpert.nexus.ui2.cli;

import java.io.IOException;
import java.util.regex.Pattern;

/**
 * CLI parity for the Replay check card of the Log detection phases panel (standing directive
 * {@code cli_parity_for_every_ui_action}): the same read-only call the screen makes ({@code log_backtest_read}, operation_admin
 * and security_admin): {@code GET /api/v2/log-findings/backtest}. The server's body is printed unchanged; the server enforces the
 * ranges, the CLI only refuses what is not a whole number.
 */
final class LogBacktestCli {

    static final String USAGE = "log-backtest [days=N] [budget_seconds=S]";
    private static final Pattern WHOLE = Pattern.compile("[0-9]{1,4}");

    private final NexusSessionCli cli;

    LogBacktestCli(NexusSessionCli cli) {
        this.cli = cli;
    }

    static void printUsage() {
        System.out.println("  " + USAGE + "   the Replay check card: replays the last N days (default 30, at most 30) of layer B without storing anything, compares with the stored findings and the alert budget (counts only)");
    }

    /** @return exit code, or -1 when {@code args[0]} is not this class's command */
    int run(String[] args) throws IOException, InterruptedException {
        if (!"log-backtest".equals(args[0])) return -1;
        StringBuilder query = new StringBuilder();
        for (int i = 1; i < args.length; i++) {
            String[] kv = args[i].split("=", 2);
            String key = kv[0];
            if (kv.length != 2 || !(key.equals("days") || key.equals("budget_seconds")) || !WHOLE.matcher(kv[1]).matches()) {
                throw new IllegalArgumentException("usage: " + USAGE);
            }
            if (query.indexOf(key + "=") >= 0) throw new IllegalArgumentException("usage: " + USAGE);
            query.append(query.length() == 0 ? '?' : '&').append(key).append('=').append(kv[1]);
        }
        return NexusSessionCli.print(cli.call("GET", "/api/v2/log-findings/backtest" + query, null));
    }
}
