package com.securityexpert.nexus.ui2.cli;

import java.io.IOException;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.regex.Pattern;

/**
 * CLI parity for after how many silent days the Event trigger status shows its informational notice (PO decision record
 * 2026-11-26 Q4; PO rule 2026-12-02 01:00): each command is the same HTTP call the screen makes, with the stored session cookie
 * and CSRF token. The server owns every check (role, the 1 to 90 day bounds, the reason's length); the CLI only shapes the request
 * and prints the server's answer, including its warning for a value above 30. {@code days=default} sends 14 (the shipped value).
 * {@code reason=} is the last argument and takes every word after it.
 */
final class EventTriggerSilenceCli {
    private static final String ROUTE = "/api/v2/event-trigger/silence-days";
    /** The shipped value (the same number as the server's default). */
    private static final int DEFAULT_DAYS = 14;
    private static final Pattern DAYS = Pattern.compile("[0-9]{1,9}");
    private static final String SHOW_USAGE = "event-trigger-silence-days";
    private static final String SET_USAGE = "event-trigger-silence-days-set days=N|default reason=<text>";

    private final NexusSessionCli cli;

    EventTriggerSilenceCli(NexusSessionCli cli) {
        this.cli = cli;
    }

    static void printUsage() {
        System.out.println("  event-trigger-silence-days                     Operations > Event trigger: after how many days without a policy-install event a source gets the informational notice (days, default, bounds, source)");
        System.out.println("  event-trigger-silence-days-set days=N|default reason=<text>   security_admin: show the notice after N silent days (1 to 90; default = 14); above 30 answers with a warning, never refuses (audited)");
    }

    /** @return exit code, or -1 when {@code args[0]} is not a silence-days command */
    int run(String[] args) throws IOException, InterruptedException {
        return switch (args[0]) {
            case "event-trigger-silence-days" -> {
                if (args.length != 1) throw new IllegalArgumentException("usage: " + SHOW_USAGE);
                yield NexusSessionCli.print(cli.call("GET", ROUTE, null));
            }
            case "event-trigger-silence-days-set" -> set(args);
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
        body.put("silence_days", value);
        body.put("reason", reason);
        return NexusSessionCli.print(cli.call("PUT", ROUTE, NexusSessionCli.json(body)));
    }
}
