package com.securityexpert.nexus.ui2.cli;

import java.io.IOException;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * CLI parity for the event trigger's direct syslog receiver ({@code PO_DECISION_RECORD_2026_12_02_EVENT_TRIGGER_DIRECT_UDP_SYSLOG.md}
 * sections 2 and 2.1): each command is the same HTTP call the Operations &gt; Event trigger screen makes, with the stored session
 * cookie and CSRF token. The server owns every check (role, closed values, the reason's length, duplicates); the CLI only
 * shapes the request and prints the server's answer. The answer never carries the address of an enrolled source (the
 * status rows have no address field), so nothing here prints one; the address is only ever sent, and only on
 * {@code event-trigger-source-add}. {@code reason=} is the last argument and takes every word after it. The receiver's rate caps
 * ({@code event-trigger-limits}, {@code event-trigger-limits-set}) can only be tightened: the server refuses a value above its
 * ceiling, and {@code default} writes the ceilings (read from the server) back. The timing of event-triggered collection
 * ({@code event-trigger-timing}, {@code event-trigger-timing-set}: backup blackout, pre-window guard, debounce, cooldown, hourly caps)
 * can only be made stricter: the server refuses a value on the loosening side with {@code TIMING_LOOSENING_NEEDS_PO}, and
 * {@code default} asks the server to write the shipped values back.
 */
final class EventTriggerCli {
    private static final String BASE = "/api/v2/event-trigger";
    private static final Pattern PORT = Pattern.compile("[0-9]{1,5}");
    private static final String RECEIVER_USAGE = "event-trigger-receiver transport=UDP|TCP|NONE [port=N] reason=<text>";
    private static final String ADD_USAGE = "event-trigger-source-add <sourceId> <address> "
            + "[vendor=CHECK_POINT|PALO_ALTO|PANORAMA|FORTIGATE|FORTIMANAGER|CISCO_ASA] [domain=<label>] "
            + "[manager=<device id> [manager-domain=<domain ref>]] reason=<text>";
    private static final String BIND_USAGE = "event-trigger-source-bind <sourceId> manager=<device id>|none "
            + "[manager-domain=<domain ref>] reason=<text>";
    private static final String REMOVE_USAGE = "event-trigger-source-remove <sourceId> reason=<text>";
    private static final Pattern WHOLE_NUMBER = Pattern.compile("[0-9]{1,9}");
    private static final String[] LIMIT_KEYS = {"per_source_rate_per_sec", "per_source_burst", "global_rate_per_sec", "global_burst"};
    private static final String LIMITS_USAGE = "event-trigger-limits";
    private static final String LIMITS_SET_USAGE = "event-trigger-limits-set per_source_rate_per_sec=N per_source_burst=N "
            + "global_rate_per_sec=N global_burst=N reason=<text>   (any subset of the four) | event-trigger-limits-set default reason=<text>";
    private static final String[] TIMING_KEYS = {"blackout_start_minute", "blackout_end_minute", "guard_start_minute",
        "quiet_debounce_seconds", "max_debounce_wait_seconds", "unit_cooldown_seconds", "unit_hourly_cap", "fleet_hourly_cap"};
    private static final String TIMING_USAGE = "event-trigger-timing";
    private static final String TIMING_SET_USAGE = "event-trigger-timing-set blackout_start_minute=N blackout_end_minute=N "
            + "guard_start_minute=N quiet_debounce_seconds=N max_debounce_wait_seconds=N unit_cooldown_seconds=N unit_hourly_cap=N "
            + "fleet_hourly_cap=N reason=<text>   (any subset of the eight) | event-trigger-timing-set default reason=<text>";
    private static final String KILL_USAGE = "event-trigger-kill-switch <GLOBAL|VENDOR|EVENT_SOURCE> <key> <on|off> reason=<text>";

    private final NexusSessionCli cli;

    EventTriggerCli(NexusSessionCli cli) {
        this.cli = cli;
    }

    static void printUsage() {
        System.out.println("  event-trigger-status                           Operations > Event trigger: kill switch, the direct syslog receiver (setting, listening, problem), enrolled sources (last event, counts since pod start, and outcomeWindow: the stored hourly counts per outcome word of the whole DEGRADED lookback, null = not measured), unenrolled and refused traffic counts, events per submit-decision outcome in the last 24 hours (decisionOutcomes; counts only)");
        System.out.println("  event-trigger-receiver transport=UDP|TCP|NONE [port=N] reason=<text>   security_admin: the direct syslog listener (NONE = not listening; applies at once; audited; the cluster exposes UDP and TCP 5514)");
        System.out.println("  event-trigger-limits                           Operations > Event trigger: the receiver's rate caps (per-source and global rate per second and burst): stored, in force, ceilings");
        System.out.println("  event-trigger-limits-set [per_source_rate_per_sec=N] [per_source_burst=N] [global_rate_per_sec=N] [global_burst=N] reason=<text>   security_admin: tighten the receiver's rate caps (never above the shipped values; applies at once; audited)");
        System.out.println("  event-trigger-limits-set default reason=<text>   security_admin: write the shipped values (the ceilings) back (audited)");
        System.out.println("  event-trigger-timing                           Operations > Event trigger: the timing of event-triggered collection (backup blackout and pre-window guard in minutes, debounce, cooldown, hourly caps): value in force, shipped value, bounds, source");
        System.out.println("  event-trigger-timing-set [blackout_start_minute=N] [blackout_end_minute=N] [guard_start_minute=N] [quiet_debounce_seconds=N] [max_debounce_wait_seconds=N] [unit_cooldown_seconds=N] [unit_hourly_cap=N] [fleet_hourly_cap=N] reason=<text>   security_admin: make the timing stricter (never looser than the shipped values: TIMING_LOOSENING_NEEDS_PO; applies within a minute; audited)");
        System.out.println("  event-trigger-timing-set default reason=<text>   security_admin: write the shipped timing values back (audited)");
        System.out.println("  event-trigger-source-add <sourceId> <address> [vendor=CHECK_POINT|PALO_ALTO|PANORAMA|FORTIGATE|FORTIMANAGER|CISCO_ASA] [domain=<label>] [manager=<device id> [manager-domain=<domain ref>]] reason=<text>   security_admin: enroll a sender by its exact address (vendor defaults to CHECK_POINT; manager = the Check Point management server whose policy its events re-read; audited; its kill-switch row starts OFF)");
        System.out.println("  event-trigger-source-bind <sourceId> manager=<device id>|none [manager-domain=<domain ref>] reason=<text>   security_admin: name (or clear) the management server, and optionally its domain, that the source's events re-read (event-trigger-status lists them as managerOptions; audited)");
        System.out.println("  event-trigger-source-remove <sourceId> reason=<text>   security_admin: remove an enrolled source (audited)");
        System.out.println("  event-trigger-kill-switch <GLOBAL|VENDOR|EVENT_SOURCE> <key> <on|off> reason=<text>   security_admin: switch one level of the event-trigger kill switch (audited)");
    }

    /** @return exit code, or -1 when {@code args[0]} is not an event-trigger command */
    int run(String[] args) throws IOException, InterruptedException {
        return switch (args[0]) {
            case "event-trigger-status" -> {
                if (args.length != 1) throw new IllegalArgumentException("usage: event-trigger-status");
                yield NexusSessionCli.print(cli.call("GET", BASE + "/status", null));
            }
            case "event-trigger-receiver" -> receiver(args);
            case "event-trigger-limits" -> {
                if (args.length != 1) throw new IllegalArgumentException("usage: " + LIMITS_USAGE);
                yield NexusSessionCli.print(cli.call("GET", BASE + "/receiver-limits", null));
            }
            case "event-trigger-limits-set" -> limitsSet(args);
            case "event-trigger-timing" -> {
                if (args.length != 1) throw new IllegalArgumentException("usage: " + TIMING_USAGE);
                yield NexusSessionCli.print(cli.call("GET", BASE + "/timing", null));
            }
            case "event-trigger-timing-set" -> timingSet(args);
            case "event-trigger-source-add" -> sourceAdd(args);
            case "event-trigger-source-remove" -> sourceRemove(args);
            case "event-trigger-source-bind" -> sourceBind(args);
            case "event-trigger-kill-switch" -> killSwitch(args);
            default -> -1;
        };
    }

    private int receiver(String[] args) throws IOException, InterruptedException {
        Map<String, String> options = options(args, 1, RECEIVER_USAGE, "transport", "port");
        String transport = options.get("transport");
        if (transport == null) throw new IllegalArgumentException("usage: " + RECEIVER_USAGE);
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("transport", transport);
        String port = options.get("port");
        if (port != null && !PORT.matcher(port).matches()) throw new IllegalArgumentException("usage: " + RECEIVER_USAGE);
        body.put("port", port == null ? null : Integer.valueOf(port));
        body.put("reason", options.get("reason"));
        return NexusSessionCli.print(cli.call("PUT", BASE + "/receiver", NexusSessionCli.json(body)));
    }

    private int limitsSet(String[] args) throws IOException, InterruptedException {
        if (args.length < 3) throw new IllegalArgumentException("usage: " + LIMITS_SET_USAGE);
        boolean defaults = args[1].equals("default");
        Map<String, String> options = options(args, defaults ? 2 : 1, LIMITS_SET_USAGE, defaults ? new String[0] : LIMIT_KEYS);
        Map<String, Object> body = new LinkedHashMap<>();
        if (defaults) {
            HttpResponse<byte[]> current = cli.call("GET", BASE + "/receiver-limits", null);
            if (current.statusCode() / 100 != 2) return NexusSessionCli.print(current);
            Matcher ceilings = Pattern.compile("\"ceilings\"\\s*:\\s*\\{([^}]*)\\}")
                    .matcher(new String(current.body(), StandardCharsets.UTF_8));
            if (!ceilings.find()) throw new IllegalArgumentException("the server did not answer with the ceilings; nothing was changed");
            for (String key : LIMIT_KEYS) {
                Matcher value = Pattern.compile("\"" + key + "\"\\s*:\\s*([0-9]{1,9})").matcher(ceilings.group(1));
                if (!value.find()) throw new IllegalArgumentException("the server did not answer with the ceilings; nothing was changed");
                body.put(key, Integer.valueOf(value.group(1)));
            }
        } else {
            for (String key : LIMIT_KEYS) {
                String value = options.get(key);
                if (value == null) continue;
                if (!WHOLE_NUMBER.matcher(value).matches()) throw new IllegalArgumentException("usage: " + LIMITS_SET_USAGE);
                body.put(key, Integer.valueOf(value));
            }
            if (body.isEmpty()) throw new IllegalArgumentException("usage: " + LIMITS_SET_USAGE);
        }
        body.put("reason", options.get("reason"));
        return NexusSessionCli.print(cli.call("PUT", BASE + "/receiver-limits", NexusSessionCli.json(body)));
    }

    private int timingSet(String[] args) throws IOException, InterruptedException {
        if (args.length < 3) throw new IllegalArgumentException("usage: " + TIMING_SET_USAGE);
        boolean defaults = args[1].equals("default");
        Map<String, String> options = options(args, defaults ? 2 : 1, TIMING_SET_USAGE, defaults ? new String[0] : TIMING_KEYS);
        Map<String, Object> body = new LinkedHashMap<>();
        if (defaults) {
            body.put("default", true);
        } else {
            for (String key : TIMING_KEYS) {
                String value = options.get(key);
                if (value == null) continue;
                if (!WHOLE_NUMBER.matcher(value).matches()) throw new IllegalArgumentException("usage: " + TIMING_SET_USAGE);
                body.put(key, Integer.valueOf(value));
            }
            if (body.isEmpty()) throw new IllegalArgumentException("usage: " + TIMING_SET_USAGE);
        }
        body.put("reason", options.get("reason"));
        return NexusSessionCli.print(cli.call("PUT", BASE + "/timing", NexusSessionCli.json(body)));
    }

    private int sourceAdd(String[] args) throws IOException, InterruptedException {
        if (args.length < 4) throw new IllegalArgumentException("usage: " + ADD_USAGE);
        Map<String, String> options = options(args, 3, ADD_USAGE, "vendor", "domain", "manager", "manager-domain");
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("sourceId", NexusSessionCli.opaque(args[1]));
        body.put("sourceAddress", args[2]);
        if (options.get("vendor") != null) body.put("vendor", options.get("vendor"));
        body.put("domainLabel", options.get("domain"));
        if (options.get("manager") != null) body.put("managerId", options.get("manager"));
        if (options.get("manager-domain") != null) body.put("managerDomainRef", options.get("manager-domain"));
        body.put("reason", options.get("reason"));
        return NexusSessionCli.print(cli.call("POST", BASE + "/sources", NexusSessionCli.json(body)));
    }

    private int sourceBind(String[] args) throws IOException, InterruptedException {
        if (args.length < 4) throw new IllegalArgumentException("usage: " + BIND_USAGE);
        Map<String, String> options = options(args, 2, BIND_USAGE, "manager", "manager-domain");
        String manager = options.get("manager");
        if (manager == null || manager.isEmpty()) throw new IllegalArgumentException("usage: " + BIND_USAGE);
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("managerId", manager.equals("none") ? null : manager);
        body.put("managerDomainRef", options.get("manager-domain"));
        body.put("reason", options.get("reason"));
        return NexusSessionCli.print(cli.call("POST", BASE + "/sources/" + NexusSessionCli.opaque(args[1]) + "/binding",
                NexusSessionCli.json(body)));
    }

    private int sourceRemove(String[] args) throws IOException, InterruptedException {
        if (args.length < 3) throw new IllegalArgumentException("usage: " + REMOVE_USAGE);
        Map<String, String> options = options(args, 2, REMOVE_USAGE);
        return NexusSessionCli.print(cli.call("POST", BASE + "/sources/" + NexusSessionCli.opaque(args[1]) + "/remove",
                NexusSessionCli.json(Map.of("reason", options.get("reason")))));
    }

    private int killSwitch(String[] args) throws IOException, InterruptedException {
        if (args.length < 5) throw new IllegalArgumentException("usage: " + KILL_USAGE);
        String level = args[1];
        if (!level.equals("GLOBAL") && !level.equals("VENDOR") && !level.equals("EVENT_SOURCE")) {
            throw new IllegalArgumentException("usage: " + KILL_USAGE);
        }
        if (!args[3].equals("on") && !args[3].equals("off")) throw new IllegalArgumentException("usage: " + KILL_USAGE);
        Map<String, String> options = options(args, 4, KILL_USAGE);
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("level", level);
        body.put("key", NexusSessionCli.opaque(args[2]));
        body.put("enabled", args[3].equals("on"));
        body.put("reason", options.get("reason"));
        return NexusSessionCli.print(cli.call("PUT", BASE + "/kill-switch", NexusSessionCli.json(body)));
    }

    /**
     * The {@code key=value} arguments from {@code from} on. Only {@code allowed} keys are accepted before {@code reason=}; the
     * words from {@code reason=} on are the reason (joined by spaces), which must not be empty.
     */
    private static Map<String, String> options(String[] args, int from, String usage, String... allowed) {
        Map<String, String> options = new LinkedHashMap<>();
        for (int i = from; i < args.length; i++) {
            String arg = args[i];
            if (arg.startsWith("reason=")) {
                String reason = String.join(" ", Arrays.copyOfRange(args, i, args.length)).substring("reason=".length()).strip();
                if (reason.isEmpty()) throw new IllegalArgumentException("usage: " + usage);
                options.put("reason", reason);
                return options;
            }
            int eq = arg.indexOf('=');
            String key = eq > 0 ? arg.substring(0, eq) : "";
            if (!Arrays.asList(allowed).contains(key) || options.containsKey(key)) throw new IllegalArgumentException("usage: " + usage);
            options.put(key, arg.substring(eq + 1));
        }
        throw new IllegalArgumentException("usage: " + usage);
    }
}
