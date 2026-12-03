package com.securityexpert.nexus.ui2.cli;

import java.io.IOException;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.regex.Pattern;

/**
 * CLI parity for Administration > Notifications and logging > Rare log events (LOG_DETECTION_ENGINE_DESIGN_2026_11_24.md
 * section 9): {@code log-templates [--rare] [days=N] [source=S] [limit=N]} and {@code log-template <templateId> [days=N]}, plus the
 * Fleet log findings tab: {@code log-fleet-findings [source=S] [limit=N]}. All three are reads of {@code system_log_read}; nothing
 * is written. The server validates every value again; this class only turns a
 * malformed word into a usage error before a request is sent.
 */
final class LogTemplateCli {
    static final String BASE_PATH = "/api/v2/log-templates";
    private static final Pattern TEMPLATE_ID = Pattern.compile("[tp][0-9a-f]{31}");
    private static final Pattern SOURCE = Pattern.compile("[a-z][a-z0-9_]{1,39}");
    private static final String LIST_USAGE = "log-templates [--rare] [days=1..28] [source=<source key>] [limit=1..200]";
    private static final String FLEET_USAGE = "log-fleet-findings [source=<source key>] [limit=1..200]";
    private static final String ONE_USAGE = "log-template <templateId> [days=1..28]";

    private final NexusSessionCli cli;

    LogTemplateCli(NexusSessionCli cli) {
        this.cli = cli;
    }

    static void printUsage() {
        System.out.println("  log-templates [--rare] [days=N] [source=S] [limit=N]   fleet rare log events: templates only a few devices carried in the last N days (default 7), worst score first");
        System.out.println("  log-fleet-findings [source=S] [limit=N]        fleet log findings: the same new template on several devices of one vendor in one window (default limit 50, at most 200)");
        System.out.println("  log-template <templateId> [days=N]             one template: per-day counts, devices carrying it (capped) and the findings that cite it");
    }

    /** @return the exit code, or -1 when {@code args[0]} is not one of these commands */
    int run(String[] args) throws IOException, InterruptedException {
        return switch (args[0]) {
            case "log-templates" -> NexusSessionCli.print(cli.call("GET", BASE_PATH + listQuery(args), null));
            case "log-fleet-findings" -> {
                List<String> pairs = new ArrayList<>();
                for (int i = 1; i < args.length; i++) pairs.add(pair(args[i], FLEET_USAGE, "source", "limit"));
                yield NexusSessionCli.print(cli.call("GET", BASE_PATH + "/fleet-findings" + query(pairs), null));
            }
            case "log-template" -> {
                if (args.length < 2 || !TEMPLATE_ID.matcher(args[1]).matches()) {
                    throw new IllegalArgumentException("usage: " + ONE_USAGE);
                }
                List<String> pairs = new ArrayList<>();
                for (int i = 2; i < args.length; i++) pairs.add(pair(args[i], ONE_USAGE, "days"));
                yield NexusSessionCli.print(cli.call("GET", BASE_PATH + "/" + args[1] + query(pairs), null));
            }
            default -> -1;
        };
    }

    private static String listQuery(String[] args) {
        List<String> pairs = new ArrayList<>();
        pairs.add("rare=true");
        for (int i = 1; i < args.length; i++) {
            if ("--rare".equals(args[i])) continue; // the only view built; accepted for the design's spelling
            pairs.add(pair(args[i], LIST_USAGE, "days", "source", "limit"));
        }
        return query(pairs);
    }

    private static String pair(String arg, String usage, String... keys) {
        int eq = arg.indexOf('=');
        if (eq <= 0) throw new IllegalArgumentException("usage: " + usage + ", got: " + arg);
        String key = arg.substring(0, eq);
        String value = arg.substring(eq + 1);
        if (!List.of(keys).contains(key)) throw new IllegalArgumentException("usage: " + usage + ", got: " + arg);
        boolean ok = switch (key) {
            case "days" -> number(value, 1, 28);
            case "limit" -> number(value, 1, 200);
            default -> SOURCE.matcher(value).matches();
        };
        if (!ok) throw new IllegalArgumentException("usage: " + usage + ", got: " + arg);
        return URLEncoder.encode(key, StandardCharsets.UTF_8) + "=" + URLEncoder.encode(value, StandardCharsets.UTF_8);
    }

    private static boolean number(String value, int min, int max) {
        try {
            int n = Integer.parseInt(value);
            return n >= min && n <= max;
        } catch (NumberFormatException e) {
            return false;
        }
    }

    private static String query(List<String> pairs) {
        return pairs.isEmpty() ? "" : "?" + String.join("&", pairs);
    }
}
