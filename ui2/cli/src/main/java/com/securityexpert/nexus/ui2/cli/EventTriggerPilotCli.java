package com.securityexpert.nexus.ui2.cli;

import java.io.IOException;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.regex.Pattern;

/**
 * CLI parity for the 14-day pilot measurement of the event trigger's direct syslog receiver: the same HTTP call the Operations
 * &gt; Event trigger screen makes ({@code GET /api/v2/event-trigger/pilot-measurement?days=N}), printed as the server answers
 * (JSON, like the other {@code event-trigger-*} commands). The server owns the range check (1 to 14) and the masking.
 *
 * <p>Also the retention of those hourly counters (PO rule 2026-12-02 01:00): {@code event-trigger-counter-retention} shows the
 * stored number of days, {@code event-trigger-counter-retention-set days=N|default reason=<text>} sets it (security_admin; the
 * server owns the range 14 to 90, the reason's length and the role). {@code default} sends the default of 90 days.</p>
 */
final class EventTriggerPilotCli {
    private static final String USAGE = "event-trigger-pilot [days=N]";
    private static final Pattern DAYS = Pattern.compile("days=([0-9]{1,3})");
    private static final String RETENTION_PATH = "/api/v2/event-trigger/counter-retention";
    private static final String RETENTION_SET_USAGE = "event-trigger-counter-retention-set days=N|default reason=<text>";
    private static final Pattern RETENTION_DAYS = Pattern.compile("days=(?:([0-9]{1,9})|default)");
    /** The default number of days the counters are kept (the same number as the server's default). */
    private static final int DEFAULT_RETENTION_DAYS = 90;

    private final NexusSessionCli cli;

    EventTriggerPilotCli(NexusSessionCli cli) {
        this.cli = cli;
    }

    static void printUsage() {
        System.out.println("  event-trigger-pilot [days=N]                   the receiver's stored hourly counts as the pilot measurement table: per UTC day (1 to 14, default 14) frames by outcome, per source and for senders not enrolled; an hour or day without a heartbeat is UNKNOWN, never 0");
        System.out.println("  event-trigger-counter-retention                how many days the hourly receiver counters are kept (14 to 90; default 90) and whether this session may change it");
        System.out.println("  event-trigger-counter-retention-set days=N|default reason=<text>   security_admin: keep the hourly counters for N days (14 to 90; default = 90); lowering removes older counters at the next hourly pass (audited)");
    }

    int run(String[] args) throws IOException, InterruptedException {
        if (args[0].equals("event-trigger-counter-retention")) {
            if (args.length != 1) throw new IllegalArgumentException("usage: event-trigger-counter-retention");
            return NexusSessionCli.print(cli.call("GET", RETENTION_PATH, null));
        }
        if (args[0].equals("event-trigger-counter-retention-set")) return retentionSet(args);
        if (args.length > 2) throw new IllegalArgumentException("usage: " + USAGE);
        String query = "";
        if (args.length == 2) {
            var matcher = DAYS.matcher(args[1]);
            if (!matcher.matches()) throw new IllegalArgumentException("usage: " + USAGE);
            query = "?days=" + matcher.group(1);
        }
        return NexusSessionCli.print(cli.call("GET", "/api/v2/event-trigger/pilot-measurement" + query, null));
    }

    private int retentionSet(String[] args) throws IOException, InterruptedException {
        if (args.length < 3) throw new IllegalArgumentException("usage: " + RETENTION_SET_USAGE);
        var days = RETENTION_DAYS.matcher(args[1]);
        if (!days.matches()) throw new IllegalArgumentException("usage: " + RETENTION_SET_USAGE);
        if (!args[2].startsWith("reason=")) throw new IllegalArgumentException("usage: " + RETENTION_SET_USAGE);
        String reason = String.join(" ", Arrays.copyOfRange(args, 2, args.length)).substring("reason=".length()).strip();
        if (reason.isEmpty()) throw new IllegalArgumentException("usage: " + RETENTION_SET_USAGE);
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("days", days.group(1) == null ? DEFAULT_RETENTION_DAYS : Integer.valueOf(days.group(1)));
        body.put("reason", reason);
        return NexusSessionCli.print(cli.call("PUT", RETENTION_PATH, NexusSessionCli.json(body)));
    }
}
