package com.securityexpert.nexus.ui2.cli;

import java.io.IOException;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.regex.Pattern;

/**
 * CLI parity for how long the durable direct-syslog events and idle scopes are kept (PO rule 2026-12-02): each command is the
 * same HTTP call the screen will make, with the stored session cookie and CSRF token. The server owns every check (role, the 2 to
 * 90 day bounds, the reason's length); the CLI only shapes the request and prints the server's answer, including its warning when
 * the window is lowered. {@code days=default} sends 90 (the default and the ceiling). {@code reason=} is the last argument and
 * takes every word after it.
 */
final class EventTriggerRetentionCli {
    private static final String ROUTE = "/api/v2/event-trigger/event-retention";
    private static final int DEFAULT_DAYS = 90;
    private static final Pattern DAYS = Pattern.compile("[0-9]{1,9}");
    private static final String SHOW_USAGE = "event-trigger-event-retention";
    private static final String SET_USAGE = "event-trigger-event-retention-set days=N|default reason=<text>";

    private final NexusSessionCli cli;

    EventTriggerRetentionCli(NexusSessionCli cli) {
        this.cli = cli;
    }

    static void printUsage() {
        System.out.println("  event-trigger-event-retention                  Operations > Event trigger: how many days the stored syslog events and idle scopes are kept (days, default, bounds, source)");
        System.out.println("  event-trigger-event-retention-set days=N|default reason=<text>   security_admin: keep them N days (2 to 90; default = 90); a shorter window deletes older rows at the next hourly pass for good (audited)");
    }

    /** @return exit code, or -1 when {@code args[0]} is not an event-retention command */
    int run(String[] args) throws IOException, InterruptedException {
        return switch (args[0]) {
            case "event-trigger-event-retention" -> {
                if (args.length != 1) throw new IllegalArgumentException("usage: " + SHOW_USAGE);
                yield NexusSessionCli.print(cli.call("GET", ROUTE, null));
            }
            case "event-trigger-event-retention-set" -> set(args);
            default -> -1;
        };
    }

    private int set(String[] args) throws IOException, InterruptedException {
        if (args.length < 3 || !args[1].startsWith("days=")) throw new IllegalArgumentException("usage: " + SET_USAGE);
        String days = args[1].substring("days=".length());
        Object value;
        if (days.equals("default")) {
            value = DEFAULT_DAYS;
        } else if (DAYS.matcher(days).matches()) {
            value = Integer.valueOf(days);
        } else {
            throw new IllegalArgumentException("usage: " + SET_USAGE);
        }
        if (!args[2].startsWith("reason=")) throw new IllegalArgumentException("usage: " + SET_USAGE);
        String reason = String.join(" ", Arrays.copyOfRange(args, 2, args.length)).substring("reason=".length()).strip();
        if (reason.isEmpty()) throw new IllegalArgumentException("usage: " + SET_USAGE);
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("days", value);
        body.put("reason", reason);
        return NexusSessionCli.print(cli.call("PUT", ROUTE, NexusSessionCli.json(body)));
    }
}
