package com.securityexpert.nexus.ui2.cli;

import java.io.IOException;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.HashSet;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;
import java.util.regex.Pattern;

/**
 * CLI parity for {@code OfflineAnalysisController}, {@code PathAnalysisController}, {@code PathValidationController},
 * {@code PathComparisonController} and {@code TopologyController} (standing directive {@code cli_parity_for_every_ui_action}): one named command per controller
 * route, using the same routes, session cookie, CSRF token and role gates as the screens. Query parameter names and request
 * bodies match the controllers verbatim; {@code -} for an optional query parameter means "not given" so the server's default
 * applies. The CLI never adds, renames or corrects a field and prints the server's answer verbatim, so the server's aiview
 * projection is the CLI's output.
 */
final class PathTopologyCli {

    private static final Pattern OPAQUE_ID = Pattern.compile("[A-Za-z0-9_.:-]{1,128}");
    private static final String[] NONE = {};

    private enum BodyKind {
        NONE,
        JSON,
        MULTIPART_OFFLINE_CSV
    }

    private record Command(
            String name,
            String method,
            String route,
            String idLabel,
            String[] query,
            BodyKind bodyKind,
            String description) {

        int minArgs() {
            int base = 1 + (idLabel == null ? 0 : 1);
            return switch (bodyKind) {
                case NONE -> base;
                case JSON -> base + 1;
                case MULTIPART_OFFLINE_CSV -> base + 2;
            };
        }

        int maxArgs() {
            return bodyKind == BodyKind.NONE ? minArgs() + query.length : minArgs();
        }

        String usage() {
            StringBuilder out = new StringBuilder(name);
            if (idLabel != null) out.append(" <").append(idLabel).append('>');
            for (String q : query) out.append(" [").append(q).append(']');
            if (bodyKind == BodyKind.JSON) out.append(" <json|@file>");
            if (bodyKind == BodyKind.MULTIPART_OFFLINE_CSV) out.append(" <mappingJson|@file> <file.csv|file.csv.gz>");
            return out.toString();
        }
    }

    private static final List<Command> COMMANDS = List.of(
            new Command("policy-offline-analyses", "GET", "/api/v2/policy/policies/{id}/offline-analyses", "policyId",
                    new String[] {"page"}, BodyKind.NONE,
                    "saved offline CSV rule-usage analyses of a policy ('-' leaves page out)"),
            new Command("policy-offline-analysis", "GET", "/api/v2/policy/offline-analyses/{id}", "analysisId",
                    NONE, BodyKind.NONE,
                    "one saved offline CSV rule-usage analysis"),
            new Command("policy-offline-analysis-upload", "POST", "/api/v2/policy/policies/{id}/offline-analyses", "policyId",
                    NONE, BodyKind.MULTIPART_OFFLINE_CSV,
                    "upload a CSV sample and column mapping for offline policy analysis"),
            new Command("policy-offline-analysis-upload-by-rule", "POST", "/api/v2/policy/offline-analyses", null,
                    NONE, BodyKind.MULTIPART_OFFLINE_CSV,
                    "upload a CSV with a mapped rule column and no policy: each row goes to the stored policy that holds its rule (answer lists the analyses and the attribution counters)"),
            new Command("policy-offline-upload-analyses", "GET", "/api/v2/policy/offline-analyses", null,
                    new String[] {"upload"}, BodyKind.NONE,
                    "the analyses one upload by rule was split into (the uploadId of the upload answer)"),
            new Command("policy-offline-analysis-delete", "DELETE", "/api/v2/policy/offline-analyses/{id}", "analysisId",
                    NONE, BodyKind.NONE,
                    "delete a saved offline policy analysis"),
            new Command("policy-offline-rule-tightening", "POST", "/api/v2/policy/policies/{id}/rule-tightening", "policyId",
                    NONE, BodyKind.MULTIPART_OFFLINE_CSV,
                    "narrower rules for one broad rule from a CSV log (mapping: ruleId, a rule column, optional maxRules and maxEntries); nothing is stored"),
            new Command("policy-offline-rule-tightening-cleanup-run", "POST",
                    "/api/v2/policy/policies/{id}/rule-tightening/cleanup-run", "policyId",
                    NONE, BodyKind.MULTIPART_OFFLINE_CSV,
                    "send chosen narrower rules into a cleanup run (mapping as policy-offline-rule-tightening, plus resultSha256 of that "
                            + "answer, choice, positions, reason, optional waitDays); switched off by default"),
            new Command("policy-offline-rule-tightening-write-preview", "POST",
                    "/api/v2/policy/policies/{id}/rule-tightening/write-preview", "policyId",
                    NONE, BodyKind.MULTIPART_OFFLINE_CSV,
                    "what writing chosen narrower rules would do (mapping as policy-offline-rule-tightening, plus level, positions, "
                            + "requestNumber, optional endsOn, resultSha256 = levelsSha256 of that answer); nothing is stored or written"),
            new Command("policy-offline-rule-tightening-write-job", "POST",
                    "/api/v2/policy/policies/{id}/rule-tightening/write-job", "policyId",
                    NONE, BodyKind.MULTIPART_OFFLINE_CSV,
                    "keep that preview as a rule change job (mapping as policy-offline-rule-tightening-write-preview, plus name and "
                            + "rehearsal, true unless \"false\"); needs approval before it runs, nothing is sent to a manager"),
            new Command("policy-merge-preview", "POST", "/api/v2/policy/policies/{id}/merge-preview", "policyId",
                    NONE, BodyKind.JSON,
                    "the merged rule of one I5 merge insight as it would be written, with its place and both proofs (body: "
                            + "insightId, requestNumber, optional collectedAt of that insight); nothing is stored or written"),
            new Command("policy-merge-job", "POST", "/api/v2/policy/policies/{id}/merge-job", "policyId",
                    NONE, BodyKind.JSON,
                    "keep that merge as a rule change job (body as policy-merge-preview, plus optional name and rehearsal, true "
                            + "unless false); needs approval before it runs, nothing is sent to a manager"),
            new Command("path-query", "POST", "/api/v2/path-analysis/query", null,
                    NONE, BodyKind.JSON,
                    "Trace path query (body: src, dst, protocol, port[, ingress_node_id, ingress_interface_name, edge_mode])"),
            new Command("path-validate", "POST", "/api/v2/path-analysis/validate", null,
                    NONE, BodyKind.JSON,
                    "submit CLASS_0 hop validation for a Trace path query (body: query fields[, branch_id])"),
            new Command("path-validation", "GET", "/api/v2/path-analysis/validate/{id}", "validationId",
                    NONE, BodyKind.NONE,
                    "recorded hop outcomes of one Trace path validation"),
            new Command("path-comparisons", "GET", "/api/v2/access-path-reports/comparisons", null,
                    NONE, BodyKind.NONE,
                    "path check: the finished Tufin runs that can be compared, and the comparisons made"),
            new Command("path-compare", "POST", "/api/v2/access-path-reports/runs/{id}/comparisons", "tufinRunId",
                    NONE, BodyKind.NONE,
                    "path check: compare the pairs of a finished Tufin run with the paths Overwatch finds now; stores the outcomes"),
            new Command("path-comparison", "GET", "/api/v2/access-path-reports/comparisons/{id}", "comparisonId",
                    NONE, BodyKind.NONE,
                    "path check: one comparison with its summary, the pairs that changed since the one before, and every pair"),
            new Command("topology", "GET", "/api/v2/topology", null,
                    NONE, BodyKind.NONE,
                    "held L3 path-analysis topology and latest snapshot header"),
            new Command("topology-exits", "GET", "/api/v2/topology/exits", null,
                    NONE, BodyKind.NONE,
                    "next-hop addresses no known device holds, by share of the routes that leave the known network"),
            new Command("topology-map", "GET", "/api/v2/topology/map", null,
                    NONE, BodyKind.NONE,
                    "the Network map's bounded drawing: units, networks, links, places where paths leave, what was cut"),
            new Command("topology-map-routes", "GET", "/api/v2/topology/map/nodes/{id}/routes", "nodeId",
                    NONE, BodyKind.NONE,
                    "the routes of one unit on the Network map (bounded)"),
            new Command("topology-overrides", "GET", "/api/v2/topology/overrides", null,
                    NONE, BodyKind.NONE,
                    "topology link overrides with their status against the held graph"),
            new Command("topology-override-add", "POST", "/api/v2/topology/overrides", null,
                    NONE, BodyKind.JSON,
                    "create a topology link override (security_admin; body: action, link_kind, a_*, b_*, reason_code[, assumed_subnet, note])"),
            new Command("topology-override-revoke", "POST", "/api/v2/topology/overrides/{id}/revoke", "overrideId",
                    NONE, BodyKind.NONE,
                    "revoke a topology link override (security_admin)"),
            new Command("topology-rebuild", "POST", "/api/v2/topology/rebuild", null,
                    NONE, BodyKind.NONE,
                    "rebuild the L3 topology from stored inventory (security_admin)"));

    private final NexusSessionCli cli;

    PathTopologyCli(NexusSessionCli cli) {
        this.cli = cli;
    }

    /** Command names, for the parity and collision tests. */
    static List<String> names() {
        return COMMANDS.stream().map(Command::name).toList();
    }

    static void printUsage() {
        for (Command command : COMMANDS) {
            System.out.println("  " + command.usage() + "   " + command.description());
        }
    }

    /** @return exit code, or -1 when {@code args[0]} is not one of this class's commands */
    int run(String[] args) throws IOException, InterruptedException {
        Command command = COMMANDS.stream().filter(c -> c.name().equals(args[0])).findFirst().orElse(null);
        if (command == null) return -1;
        if (args.length < command.minArgs() || args.length > command.maxArgs()) {
            throw new IllegalArgumentException("usage: " + command.usage());
        }
        int next = 1;
        String route = command.route();
        if (command.idLabel() != null) {
            route = route.replace("{id}", opaqueId(args[next++], command.usage()));
        }
        return switch (command.bodyKind()) {
            case NONE -> {
                List<String> query = new ArrayList<>();
                for (int i = 0; i < command.query().length && next < args.length; i++, next++) {
                    if (!args[next].equals("-")) {
                        query.add(command.query()[i] + "=" + URLEncoder.encode(args[next], StandardCharsets.UTF_8));
                    }
                }
                String fullPath = route + (query.isEmpty() ? "" : "?" + String.join("&", query));
                HttpResponse<byte[]> response = cli.call(command.method(), fullPath, null);
                int exit = NexusSessionCli.print(response);
                if (exit == 0 && command.name().equals("topology-map")) {
                    middleLines(new String(response.body(), StandardCharsets.UTF_8)).forEach(System.err::println);
                }
                if (exit == 0 && command.name().equals("path-comparison")) {
                    assumptionLines(new String(response.body(), StandardCharsets.UTF_8)).forEach(System.err::println);
                    nextReadLines(new String(response.body(), StandardCharsets.UTF_8)).forEach(System.err::println);
                }
                yield exit;
            }
            case JSON -> {
                HttpResponse<byte[]> response = cli.call(command.method(), route, jsonBody(args[next], command.usage()));
                int exit = NexusSessionCli.print(response);
                if (exit == 0 && command.name().equals("path-query")) {
                    assumptionLines(new String(response.body(), StandardCharsets.UTF_8)).forEach(System.err::println);
                }
                yield exit;
            }
            case MULTIPART_OFFLINE_CSV -> uploadOfflineAnalysis(route, args[next], args[next + 1], command.usage());
        };
    }

    /**
     * One line per device between the firewalls in a map answer: its kind, name, gateway addresses and how many units are
     * attached. Written beside the answer, so standard output stays the server's answer alone; the values are the
     * server's own (masked for aiview). An answer without {@code middle} gives no line.
     */
    static List<String> middleLines(String body) {
        Object answer;
        try {
            answer = MiniJson.parse(body.strip());
        } catch (IllegalArgumentException notJson) {
            return List.of();
        }
        if (!(answer instanceof Map<?, ?> map) || !(map.get("middle") instanceof Map<?, ?> middle)) {
            return List.of();
        }
        List<String> lines = new ArrayList<>();
        for (Map<?, ?> device : rows(middle.get("devices"))) {
            List<String> gateways = new ArrayList<>();
            Set<Object> ids = new HashSet<>();
            for (Map<?, ?> gateway : rows(middle.get("gateways"))) {
                if (gateway.get("device_id") != null && gateway.get("device_id").equals(device.get("id"))) {
                    ids.add(gateway.get("id"));
                    gateways.add(String.valueOf(gateway.get("address")));
                }
            }
            Set<Object> units = new HashSet<>();
            for (Map<?, ?> attachment : rows(middle.get("attachments"))) {
                if (ids.contains(attachment.get("gateway_id"))) {
                    units.add(attachment.get("node_id"));
                }
            }
            Object name = device.get("name");
            lines.add(device.get("kind") + " " + (name == null ? "name not read" : name) + ": gateways "
                    + (gateways.isEmpty() ? "none" : String.join(", ", gateways)) + "; attached units " + units.size());
        }
        return lines;
    }

    /**
     * The assumption an answer rests on, in words, beside the server's answer: a fabric without a route that was not taken
     * as a start next to a firewall (path query), and how many compared pairs were decided that way (path comparison). The
     * names are the server's own (masked for aiview). An answer without such an assumption gives no line.
     */
    static List<String> assumptionLines(String body) {
        Object answer;
        try {
            answer = MiniJson.parse(body.strip());
        } catch (IllegalArgumentException notJson) {
            return List.of();
        }
        if (!(answer instanceof Map<?, ?> map)) {
            return List.of();
        }
        Set<String> lines = new LinkedHashSet<>();
        if (map.get("ingress") instanceof Map<?, ?> ingress) {
            rows(ingress.get("set_aside")).forEach(a -> lines.add("Assumption: ACI fabric " + fabricName(a)
                    + " also holds the source network and has no route to the destination; it was set aside and the path "
                    + "starts at the firewall."));
        }
        for (Map<?, ?> branch : rows(map.get("branches"))) {
            if (branch.get("return_path") instanceof Map<?, ?> reply) {
                rows(reply.get("set_aside")).forEach(a -> lines.add("Assumption: ACI fabric " + fabricName(a)
                        + " also holds the destination network and has no route back to the source; it was set aside and "
                        + "the reply starts at the firewall."));
            }
        }
        if (map.get("summary") instanceof Map<?, ?> summary
                && summary.get("decidedWithAnAssumption") instanceof Map<?, ?> assumed
                && assumed.get("count") instanceof Number count && count.longValue() > 0) {
            lines.add("Assumption: " + count.longValue() + " of the " + assumed.get("of") + " pairs Overwatch decided were "
                    + "decided after setting aside an ACI fabric without a route (see each pair's assumption).");
        }
        return List.copyOf(lines);
    }

    static final int TABLE_ROWS = 50;

    /**
     * The two lists of a path comparison's summary as plain tables: the next hops that keep pairs undecided and the old
     * policies that do. The values are the server's own (masked for aiview). An answer without the lists gives no line.
     */
    static List<String> nextReadLines(String body) {
        Object answer;
        try {
            answer = MiniJson.parse(body.strip());
        } catch (IllegalArgumentException notJson) {
            return List.of();
        }
        if (!(answer instanceof Map<?, ?> map) || !(map.get("summary") instanceof Map<?, ?> summary)) {
            return List.of();
        }
        List<String> lines = new ArrayList<>();
        if (summary.get("whatToReadNext") instanceof Map<?, ?> next && count(next.get("pairs")) > 0) {
            lines.add("What to read next: " + count(next.get("pairs")) + " pairs stopped before an unread next hop.");
            lines.add("Reading the routes of these devices would let Overwatch continue "
                    + count(next.get("pairsBehindAnUnreadDevice")) + " pairs (a pair may then stop at the next hop).");
            lines.add("pairs | last node | context | next hop | what the inventory knows");
            List<Map<?, ?>> rows = rows(next.get("rows"));
            rows.stream().limit(TABLE_ROWS).forEach(row -> {
                Map<?, ?> node = row.get("lastNode") instanceof Map<?, ?> found ? found : Map.of();
                lines.add(count(row.get("pairs")) + " | " + node.get("kind") + " " + said(node.get("name"), "name not read")
                        + " | " + said(node.get("context"), "-") + " | "
                        + said(row.get("nextHop"), "not in the routes held now") + " | " + knownWords(row));
            });
            more(lines, rows.size());
            notRecorded(lines, next);
        }
        if (summary.get("oldPolicies") instanceof Map<?, ?> old && count(old.get("pairs")) > 0) {
            lines.add("Old policies: " + count(old.get("pairs")) + " pairs are undecided because a bound policy is old or "
                    + "out of sync.");
            lines.add("pairs | unit | policy | why | collected | age at the comparison | limit");
            List<Map<?, ?>> rows = rows(old.get("rows"));
            rows.stream().limit(TABLE_ROWS).forEach(row -> {
                Map<?, ?> unit = row.get("unit") instanceof Map<?, ?> found ? found : Map.of();
                String why = switch (String.valueOf(row.get("cause"))) {
                    case "OLDER_THAN_LIMIT" -> "older than the limit";
                    case "MANAGER_OUT_OF_SYNC" -> "manager reports out of sync";
                    case "COLLECTION_TIME_UNREADABLE" -> "collection time unreadable";
                    default -> String.valueOf(row.get("cause"));
                };
                lines.add(count(row.get("pairs")) + " | " + unit.get("kind") + " " + said(unit.get("name"), "name not read")
                        + " | " + said(row.get("policyId"), "not identified") + " | " + why + " | "
                        + said(row.get("collectedAt"), "unknown") + " | " + hours(row.get("ageSeconds")) + " | "
                        + hours(row.get("limitSeconds")));
            });
            more(lines, rows.size());
            notRecorded(lines, old);
        }
        if (summary.get("startProblems") instanceof Map<?, ?> starts && count(starts.get("pairs")) > 0) {
            lines.add("Start not found: " + count(starts.get("pairs")) + " pairs have no start or several.");
            lines.add("pairs | source network | why | what the network map says | possible starts (none is chosen)");
            List<Map<?, ?>> rows = rows(starts.get("rows"));
            rows.stream().limit(TABLE_ROWS).forEach(row -> lines.add(count(row.get("pairs")) + " | "
                    + said(row.get("sourceNetwork"), "unknown")
                    + (Boolean.TRUE.equals(row.get("networkKnown")) ? "" : " (one address, no network known)") + " | "
                    + startWords(String.valueOf(row.get("cause"))) + " | " + mapWords(row.get("mapReasons")) + " | "
                    + candidateWords(rows(row.get("candidates")))));
            more(lines, rows.size());
            notRecorded(lines, starts);
        }
        return lines;
    }

    private static String startWords(String cause) {
        return switch (cause) {
            case "NOT_IN_A_STORED_NETWORK" -> "in no stored network";
            case "NETWORK_ON_NO_UNIT" -> "in a network that hangs on no unit";
            case "SEVERAL_NETWORKS" -> "in several networks";
            case "SEVERAL_UNITS_BEHIND" -> "behind several units";
            case "CAUSE_NOT_SAID" -> "no start found, cause cannot be said";
            default -> cause;
        };
    }

    private static String mapWords(Object reasons) {
        return reasons instanceof List<?> list && !list.isEmpty()
                ? list.stream().map(String::valueOf).collect(java.util.stream.Collectors.joining(", ")) : "-";
    }

    private static String candidateWords(List<Map<?, ?>> units) {
        if (units.isEmpty()) {
            return "-";
        }
        String said = units.stream().limit(TABLE_ROWS)
                .map(u -> u.get("kind") + " " + said(u.get("name"), said(u.get("deviceId"), "name not read")) + " (context "
                        + said(u.get("context"), "-") + ")")
                .collect(java.util.stream.Collectors.joining("; "));
        return units.size() > TABLE_ROWS ? said + "; +" + (units.size() - TABLE_ROWS) + " more" : said;
    }

    private static String knownWords(Map<?, ?> row) {
        String devices = rows(row.get("devices")).stream().map(d -> said(d.get("name"), String.valueOf(d.get("deviceId")))
                + " (" + d.get("vendor") + ", " + (Boolean.TRUE.equals(d.get("routesRead")) ? "routes are read"
                        : "not read: " + d.get("notReadReason")
                                + (d.get("lastJobReason") == null ? "" : ", last job " + d.get("lastJobReason")))
                + ")").collect(java.util.stream.Collectors.joining("; "));
        return switch (String.valueOf(row.get("known"))) {
            case "DEVICE" -> "device " + devices;
            case "SEVERAL_DEVICES" -> "several devices hold this address: " + devices;
            case "KNOWN_NETWORK_NO_DEVICE" -> "inside a known network, no device";
            case "NOTHING_KNOWN" -> "nothing known";
            default -> "cannot be said; run the comparison again";
        };
    }

    private static void more(List<String> lines, int rows) {
        if (rows > TABLE_ROWS) {
            lines.add("+" + (rows - TABLE_ROWS) + " more rows");
        }
    }

    private static void notRecorded(List<String> lines, Map<?, ?> list) {
        if (count(list.get("pairsNotRecorded")) > 0) {
            lines.add(count(list.get("pairsNotRecorded")) + " pairs are not in this table: the comparison was made before "
                    + "this was kept, or the detail is not known. Run the comparison again.");
        }
    }

    private static long count(Object value) {
        return value instanceof Number number ? number.longValue() : 0;
    }

    private static String said(Object value, String otherwise) {
        return value == null ? otherwise : String.valueOf(value);
    }

    private static String hours(Object seconds) {
        return seconds instanceof Number number
                ? String.format(java.util.Locale.ROOT, "%.1f h", number.longValue() / 3600.0) : "unknown";
    }

    private static String fabricName(Map<?, ?> fabric) {
        Object name = fabric.get("hostname") == null ? fabric.get("node_id") : fabric.get("hostname");
        return fabric.get("routing_context") == null ? String.valueOf(name)
                : name + " (VRF " + fabric.get("routing_context") + ")";
    }

    private static List<Map<?, ?>> rows(Object value) {
        List<Map<?, ?>> rows = new ArrayList<>();
        if (value instanceof List<?> list) {
            list.forEach(item -> {
                if (item instanceof Map<?, ?> row) {
                    rows.add(row);
                }
            });
        }
        return rows;
    }

    private int uploadOfflineAnalysis(String route, String mappingArg, String csvArg, String usage)
            throws IOException, InterruptedException {
        String mapping = jsonBody(mappingArg, usage);
        Path csv = Path.of(csvArg);
        if (!Files.isRegularFile(csv)) {
            throw new IllegalArgumentException("usage: no such file: " + csv);
        }
        NexusSessionCli.Session session = cli.loadSession().orElseThrow(
                () -> new IllegalArgumentException("usage: not logged in: run 'login <baseUrl> <username>' first"));
        String boundary = "nexus-cli-" + UUID.randomUUID();
        HttpRequest.Builder request = HttpRequest.newBuilder(URI.create(session.baseUrl() + route))
                .header("Cookie", NexusSessionCli.SESSION_COOKIE + "=" + session.cookie())
                .header("X-CSRF-Token", session.csrf())
                .header("Origin", NexusSessionCli.originOf(session.baseUrl()))
                .header("Content-Type", "multipart/form-data; boundary=" + boundary);
        if (cli.businessHoursAck()) {
            request.header(NexusSessionCli.BUSINESS_HOURS_ACK_HEADER, "true");
        }
        HttpRequest built = request.POST(multipartOfflineCsv(mapping, csv, boundary)).build();
        return NexusSessionCli.print(cli.client().send(built, HttpResponse.BodyHandlers.ofByteArray()));
    }

    static HttpRequest.BodyPublisher multipartOfflineCsv(String mapping, Path csv, String boundary) throws IOException {
        String filename = csv.getFileName().toString().replace("\"", "_").replace("\r", "_").replace("\n", "_");
        return HttpRequest.BodyPublishers.concat(
                HttpRequest.BodyPublishers.ofString("--" + boundary
                        + "\r\nContent-Disposition: form-data; name=\"mapping\"\r\n\r\n" + mapping + "\r\n--" + boundary
                        + "\r\nContent-Disposition: form-data; name=\"file\"; filename=\"" + filename
                        + "\"\r\nContent-Type: text/csv\r\n\r\n", StandardCharsets.UTF_8),
                HttpRequest.BodyPublishers.ofFile(csv),
                HttpRequest.BodyPublishers.ofString("\r\n--" + boundary + "--\r\n", StandardCharsets.UTF_8));
    }

    static String jsonBody(String argument, String usage) throws IOException {
        if (argument == null || argument.isBlank() || argument.equals("@")) {
            throw new IllegalArgumentException("usage: " + usage);
        }
        if (argument.startsWith("@")) {
            Path file = Path.of(argument.substring(1));
            if (!Files.isRegularFile(file)) {
                throw new IllegalArgumentException("usage: no such file: " + file);
            }
            return Files.readString(file, StandardCharsets.UTF_8);
        }
        return argument;
    }

    static String opaqueId(String value, String usage) {
        if (value == null || value.equals("-") || value.equals(".") || value.equals("..") || !OPAQUE_ID.matcher(value).matches()) {
            throw new IllegalArgumentException("usage: " + usage);
        }
        return value;
    }
}
