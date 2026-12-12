package com.securityexpert.nexus.ui2.cli;

import java.io.IOException;
import java.net.URLEncoder;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.List;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * CLI parity for Administration > Notifications and logging > Rare log events (LOG_DETECTION_ENGINE_DESIGN_2026_11_24.md
 * section 9): {@code log-templates [--rare] [days=N] [source=S] [limit=N]}, {@code log-templates device=<id> [days=N] [source=S] [limit=N]}
 * (the templates ONE device produced, "Templates seen") and {@code log-template <templateId> [days=N]}, plus the
 * Fleet log findings tab: {@code log-fleet-findings [source=S] [limit=N]}. All three are reads of {@code system_log_read}; nothing
 * is written. The server validates every value again; this class only turns a
 * malformed word into a usage error before a request is sent.
 */
final class LogTemplateCli {
    static final String BASE_PATH = "/api/v2/log-templates";
    private static final Pattern TEMPLATE_ID = Pattern.compile("[tp][0-9a-f]{31}");
    private static final Pattern DEVICE = Pattern.compile("[A-Za-z0-9_.:-]{1,128}");
    private static final Pattern SOURCE = Pattern.compile("[a-z][a-z0-9_]{1,39}");
    private static final String LIST_USAGE = "log-templates [--rare | device=<device id>] [days=1..28] [source=<source key>] [limit=1..200]";
    private static final String FLEET_USAGE = "log-fleet-findings [source=<source key>] [limit=1..200]";
    private static final String ONE_USAGE = "log-template <templateId> [days=1..28]";

    private final NexusSessionCli cli;

    LogTemplateCli(NexusSessionCli cli) {
        this.cli = cli;
    }

    static void printUsage() {
        System.out.println("  log-templates [--rare] [days=N] [source=S] [limit=N]   fleet rare log events: templates only a few devices carried in the last N days (default 7), worst score first");
        System.out.println("  log-templates device=<id> [days=N] [source=S] [limit=N]   Templates seen: the templates ONE device produced in the last N days (default 7): lines, days seen, first/last seen, rare, evidence finding id");
        System.out.println("  log-fleet-findings [source=S] [limit=N]        fleet log findings: the same new template on several devices of one vendor in one window (default limit 50, at most 200)");
        System.out.println("  log-template <templateId> [days=N]             one template: per-day counts, devices carrying it (capped), the findings that cite it and up to 3 example pointers with their syslog-view command");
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
                HttpResponse<byte[]> response = cli.call("GET", BASE_PATH + "/" + args[1] + query(pairs), null);
                int exit = NexusSessionCli.print(response);
                if (response.statusCode() / 100 == 2) printExamples(new String(response.body(), StandardCharsets.UTF_8));
                yield exit;
            }
            default -> -1;
        };
    }

    private static final Pattern EXAMPLES_ARRAY = Pattern.compile("\"examples\"\\s*:\\s*\\[(.*?)\\]", Pattern.DOTALL);
    private static final Pattern EXAMPLE_OBJECT = Pattern.compile("\\{[^{}]*\\}");
    private static final Pattern CHUNK_ID = Pattern.compile("[A-Za-z0-9_.:-]{1,128}");
    private static final int PAGE_UNIT = 1024;
    private static final int PAGE_MAX = 256 * 1024;

    /**
     * The example pointers of the answer (design section 9, "Show an example"): one row per pointer and the {@code syslog-view}
     * command that reads its line through the masked path. The line itself is never read or printed here; the answer carries
     * pointers only. A pointer outside the closed chunk-id character set is skipped rather than turned into a command.
     */
    static void printExamples(String body) {
        Matcher array = EXAMPLES_ARRAY.matcher(body);
        String state = NexusSessionCli.jsonString(body, "examples_state").orElse("UNKNOWN");
        if (!array.find()) return;
        Matcher objects = EXAMPLE_OBJECT.matcher(array.group(1));
        int n = 0;
        StringBuilder out = new StringBuilder();
        while (objects.find()) {
            String o = objects.group();
            String chunk = NexusSessionCli.jsonString(o, "chunk_id").orElse("");
            Long offset = number(o, "offset");
            Long length = number(o, "length");
            if (!CHUNK_ID.matcher(chunk).matches() || offset == null || length == null) continue;
            n++;
            out.append("  ").append(n).append(". ").append(NexusSessionCli.jsonString(o, "device").orElse("device name unknown"))
                    .append(" ").append(NexusSessionCli.jsonString(o, "day").orElse("?"))
                    .append(" ").append(NexusSessionCli.jsonString(o, "source").orElse("?"))
                    .append(" chunk=").append(chunk).append(" offset=").append(offset).append(" length=").append(length).append('\n')
                    .append("     syslog-view ").append(chunk).append(" offset=").append(offset).append(" limit=")
                    .append(pageLimit(length)).append('\n');
        }
        System.out.println("examples (" + state + "): " + n + " pointer" + (n == 1 ? "" : "s")
                + (n > 0 ? "; read a line with the command below it (masked by default)" : ""));
        System.out.print(out);
    }

    private static final Pattern ROW_START = Pattern.compile("\"template_id\"\\s*:\\s*\"(t[0-9a-f]{31})\"");

    /**
     * The catalog figures of each template row of a {@code log-templates-draft} answer (design section 9): lines per day,
     * chronic share with its device counts, active suppressions, and the scenario cards its marker feeds. A figure the service
     * could not read prints "not measured" (a template with no baseline prints "no baseline"); it is never printed as 0. A row
     * without the {@code linked_cards} key (an older answer) prints "not reported"; an empty list prints "none". Rows are cut at each template id; the
     * stored vocabulary form may hold braces, so no object is cut by brace. Counts only, no log text.
     */
    static void printCatalogStats(String body) {
        Matcher rows = ROW_START.matcher(body);
        List<int[]> spans = new ArrayList<>();
        List<String> ids = new ArrayList<>();
        while (rows.find()) {
            if (!spans.isEmpty()) spans.get(spans.size() - 1)[1] = rows.start();
            spans.add(new int[] {rows.start(), body.length()});
            ids.add(rows.group(1));
        }
        if (ids.isEmpty()) return;
        System.out.println("per template: lines/day, chronic, suppressed, feeds cards (lines / usable days over the devices that have it; "
                + "chronic = present on >=80 % of >=7 usable days; not measured = not read, never zero; feeds cards = scenario cards "
                + "derived from this template's marker)");
        for (int i = 0; i < ids.size(); i++) {
            String row = body.substring(spans.get(i)[0], spans.get(i)[1]);
            System.out.println("  " + ids.get(i) + "  lines/day " + linesPerDay(row) + " | chronic " + chronic(row) + " | suppressed "
                    + suppressed(row) + " | feeds cards " + linkedCards(row));
        }
    }

    private static final Pattern LINKED_CARDS = Pattern.compile("\"linked_cards\"\\s*:\\s*\\[([^\\]]*)\\]");
    private static final Pattern CARD_NAME = Pattern.compile("\"name\"\\s*:\\s*\"([^\"]*)\"");

    private static String linkedCards(String row) {
        Matcher list = LINKED_CARDS.matcher(row);
        if (!list.find()) return "not reported";
        List<String> names = new ArrayList<>();
        Matcher n = CARD_NAME.matcher(list.group(1));
        while (n.find()) names.add(n.group(1));
        return names.isEmpty() ? "none" : String.join(", ", names);
    }

    private static String linesPerDay(String row) {
        Matcher m = Pattern.compile("\"lines_per_day\"\\s*:\\s*(-?\\d+(?:\\.\\d+)?)").matcher(row);
        return m.find() ? m.group(1) : "not measured";
    }

    private static String chronic(String row) {
        String state = NexusSessionCli.jsonString(row, "chronic_state").orElse("NOT_MEASURED");
        if ("NO_BASELINE".equals(state)) return "no baseline";
        Long chronic = number(row, "chronic_devices");
        Long total = number(row, "stat_devices");
        if (!"OK".equals(state) || chronic == null || total == null || total <= 0) return "not measured";
        return chronic + " of " + total + " devices, " + Math.round(100.0 * chronic / total) + " %";
    }

    private static String suppressed(String row) {
        Long n = number(row, "active_suppressions");
        return n == null ? "not measured" : Long.toString(n);
    }

    /** The page size requested for one pointer: its line plus a terminator, at least 1 KiB, in whole KiB (as the web screen does). */
    static int pageLimit(long length) {
        long wanted = Math.max(length + 2, PAGE_UNIT);
        return (int) Math.min(PAGE_MAX, ((wanted + PAGE_UNIT - 1) / PAGE_UNIT) * PAGE_UNIT);
    }

    private static Long number(String object, String key) {
        Matcher m = Pattern.compile("\"" + key + "\"\\s*:\\s*(\\d{1,12})").matcher(object);
        return m.find() ? Long.parseLong(m.group(1)) : null;
    }

    private static String listQuery(String[] args) {
        List<String> pairs = new ArrayList<>();
        boolean device = false;
        boolean rare = false;
        for (int i = 1; i < args.length; i++) {
            if ("--rare".equals(args[i])) { // the fleet view; accepted for the design's spelling
                rare = true;
                continue;
            }
            if (args[i].startsWith("device=")) device = true;
            pairs.add(pair(args[i], LIST_USAGE, "days", "source", "limit", "device"));
        }
        if (device && rare) throw new IllegalArgumentException("usage: " + LIST_USAGE);
        if (!device) pairs.add(0, "rare=true");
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
            case "device" -> DEVICE.matcher(value).matches();
            default -> SOURCE.matcher(value).matches();
        };
        if (!ok) throw new IllegalArgumentException("usage: " + usage + ", got: " + arg);
        return URLEncoder.encode("device".equals(key) ? "device_id" : key, StandardCharsets.UTF_8) + "=" + URLEncoder.encode(value, StandardCharsets.UTF_8);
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
