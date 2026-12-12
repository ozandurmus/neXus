package com.securityexpert.nexus.ui2.cli;

import java.io.IOException;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.regex.Pattern;

/**
 * CLI parity for the Event trigger status settings (PO decision record 2026-11-26 Q4; PO rule 2026-12-02 01:00): after how many
 * silent days a source gets the informational notice, and the two liveness windows of an event source (relay heartbeat window and
 * reconnect grace, V386) and the DEGRADED lookback in days (V389). Each command is the same HTTP call the screen makes, with the stored session cookie and CSRF token. The
 * server owns every check (role, the bounds, the reason's length); the CLI only shapes the request and prints the server's answer,
 * including its warnings. {@code default} sends the shipped value (14 days, 15 minutes, 5 minutes, 7 days). A write names at least one of
 * {@code days=}, {@code heartbeat=}, {@code grace=} and {@code lookback=}; a number it leaves out stays as stored. {@code reason=} is the last
 * argument and takes every word after it.
 */
final class EventTriggerSilenceCli {
    private static final String ROUTE = "/api/v2/event-trigger/silence-days";
    /** The shipped values (the same numbers as the server's defaults). */
    private static final int DEFAULT_DAYS = 14;
    private static final int DEFAULT_HEARTBEAT_MINUTES = 15;
    private static final int DEFAULT_GRACE_MINUTES = 5;
    private static final int DEFAULT_LOOKBACK_DAYS = 7;
    private static final Pattern NUMBER = Pattern.compile("[0-9]{1,9}");
    private static final String SHOW_USAGE = "event-trigger-silence-days";
    private static final String SET_USAGE =
            "event-trigger-silence-days-set [days=N|default] [heartbeat=MINUTES|default] [grace=MINUTES|default] [lookback=DAYS|default] reason=<text> (at least one number)";

    /** CLI key, wire key and shipped default of each number, in the order of the request body. */
    private static final String[][] SETTINGS = {
            {"days", "silence_days", String.valueOf(DEFAULT_DAYS)},
            {"heartbeat", "heartbeat_window_minutes", String.valueOf(DEFAULT_HEARTBEAT_MINUTES)},
            {"grace", "reconnect_grace_minutes", String.valueOf(DEFAULT_GRACE_MINUTES)},
            {"lookback", "degraded_lookback_days", String.valueOf(DEFAULT_LOOKBACK_DAYS)}};

    private final NexusSessionCli cli;

    EventTriggerSilenceCli(NexusSessionCli cli) {
        this.cli = cli;
    }

    static void printUsage() {
        System.out.println("  event-trigger-silence-days                     Operations > Event trigger: the silent-source notice days, the two source liveness windows (relay heartbeat window, reconnect grace) and the DEGRADED lookback with default, bounds and source");
        System.out.println("  event-trigger-silence-days-set [days=N|default] [heartbeat=MINUTES|default] [grace=MINUTES|default] [lookback=DAYS|default] reason=<text>   security_admin: notice after N silent days (1 to 90; default 14), relay heartbeat window (2 to 120 min; default 15), reconnect grace (1 to 60 min; default 5), DEGRADED lookback (1 to 14 days; default 7); a number left out stays; a long value answers with a warning, never refuses (audited)");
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
        Map<String, Object> given = new LinkedHashMap<>();
        int reasonAt = -1;
        for (int i = 1; i < args.length; i++) {
            if (args[i].startsWith("reason=")) {
                reasonAt = i;
                break;
            }
            String[] setting = settingOf(args[i]);
            if (setting == null || given.containsKey(setting[1])) throw new IllegalArgumentException("usage: " + SET_USAGE);
            String text = args[i].substring(setting[0].length() + 1);
            if (text.equals("default")) {
                given.put(setting[1], Integer.valueOf(setting[2]));
            } else if (NUMBER.matcher(text).matches()) {
                given.put(setting[1], Integer.valueOf(text));
            } else {
                throw new IllegalArgumentException("usage: " + SET_USAGE);
            }
        }
        if (given.isEmpty() || reasonAt < 0) throw new IllegalArgumentException("usage: " + SET_USAGE);
        String reason = String.join(" ", Arrays.copyOfRange(args, reasonAt, args.length)).substring("reason=".length()).strip();
        if (reason.isEmpty()) throw new IllegalArgumentException("usage: " + SET_USAGE);
        Map<String, Object> body = new LinkedHashMap<>();
        for (String[] setting : SETTINGS) {
            if (given.containsKey(setting[1])) body.put(setting[1], given.get(setting[1]));
        }
        body.put("reason", reason);
        return NexusSessionCli.print(cli.call("PUT", ROUTE, NexusSessionCli.json(body)));
    }

    /** The setting a {@code key=value} argument names, or null for an unknown key. */
    private static String[] settingOf(String arg) {
        for (String[] setting : SETTINGS) {
            if (arg.startsWith(setting[0] + "=")) return setting;
        }
        return null;
    }
}
