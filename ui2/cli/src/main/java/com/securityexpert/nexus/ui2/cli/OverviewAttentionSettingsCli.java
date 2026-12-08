package com.securityexpert.nexus.ui2.cli;

import java.io.IOException;
import java.util.LinkedHashMap;
import java.util.Map;

/**
 * CLI parity for Administration > Home attention thresholds (standing directive {@code cli_parity_for_every_ui_action}): the
 * two commands send the screen's own route and body, with the stored session cookie and CSRF token. The CLI refuses an unknown
 * key, a repeated key and a number outside its range before any call (the service checks everything again); {@code default}
 * sends the setting's default (7 / 30 / 7), which the service declares as {@code defaults}.
 */
final class OverviewAttentionSettingsCli {
    static final String ROUTE = "/api/v2/overview/attention-settings";
    static final String USAGE = "overview-attention-settings-set backup_stale_days=N|default license_soon_days=N|default change_window_days=N|default (any subset)";
    /** key -> {default, min, max}: the numbers the service declares and the V362 table enforces. */
    private static final Map<String, int[]> KEYS = new LinkedHashMap<>();
    static {
        KEYS.put("backup_stale_days", new int[] {7, 1, 90});
        KEYS.put("license_soon_days", new int[] {30, 1, 59});
        KEYS.put("change_window_days", new int[] {7, 1, 31});
    }

    private final NexusSessionCli cli;

    OverviewAttentionSettingsCli(NexusSessionCli cli) {
        this.cli = cli;
    }

    static void printUsage() {
        System.out.println("  overview-attention-settings                    Administration > Home attention thresholds: backup too old, license ends soon, change look-back (whole days)");
        System.out.println("  overview-attention-settings-set <key>=N|default ...   security_admin (audited), any subset: backup_stale_days 1-90 (default 7), license_soon_days 1-59 (30),");
        System.out.println("                                                 change_window_days 1-31 (7); default sets that key's default");
    }

    /** @return exit code, or -1 when {@code args[0]} is not an overview attention settings command */
    int run(String[] args) throws IOException, InterruptedException {
        return switch (args[0]) {
            case "overview-attention-settings" -> {
                if (args.length != 1) throw new IllegalArgumentException("overview-attention-settings");
                yield NexusSessionCli.print(cli.call("GET", ROUTE, null));
            }
            case "overview-attention-settings-set" -> NexusSessionCli.print(cli.call("PUT", ROUTE, body(args)));
            default -> -1;
        };
    }

    /**
     * {@code overview-attention-settings-set <key>=N|default ...}: one to three arguments, each key at most once; a whole number
     * inside the key's range is sent as a JSON number, {@code default} as the key's default. Anything else is usage, never a call.
     */
    static String body(String[] args) {
        if (args.length < 2 || args.length > 1 + KEYS.size()) throw new IllegalArgumentException(USAGE);
        Map<String, Integer> typed = new LinkedHashMap<>();
        for (int i = 1; i < args.length; i++) {
            int eq = args[i].indexOf('=');
            String key = eq <= 0 ? "" : args[i].substring(0, eq);
            int[] range = KEYS.get(key);
            if (range == null || typed.containsKey(key)) throw new IllegalArgumentException(USAGE + ", got: " + String.join(" ", args));
            String value = args[i].substring(eq + 1).strip();
            if (value.equals("default")) {
                typed.put(key, range[0]);
            } else if (value.matches("[0-9]{1,9}") && Integer.parseInt(value) >= range[1] && Integer.parseInt(value) <= range[2]) {
                typed.put(key, Integer.parseInt(value));
            } else {
                throw new IllegalArgumentException(key + " must be a whole number of days from " + range[1] + " to " + range[2] + " or default, got: " + value);
            }
        }
        StringBuilder body = new StringBuilder("{");
        typed.forEach((key, value) -> body.append(body.length() > 1 ? "," : "").append('"').append(key).append("\":").append(value));
        return body.append('}').toString();
    }
}
