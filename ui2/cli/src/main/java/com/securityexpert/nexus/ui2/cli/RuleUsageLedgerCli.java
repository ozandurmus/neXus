package com.securityexpert.nexus.ui2.cli;

import java.io.IOException;
import java.net.URI;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import java.util.UUID;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * CLI parity for the rule object usage ledger screen. Table driven commands (rou-ledger, rou-ledger-aliases, rou-ledger-alias-confirm,
 * rou-ledger-alias-remove, rou-ledger-upload, rou-ledger-upload-delete, rou-ledger-value-sets-delete) mirror every route of {@code RuleUsageLedgerController}, and rou-ledger-readiness the route of {@code RuleUsageLedgerReadinessController}; the
 * day upload below is the multi-file queue.
 *
 * <p>CLI parity for the day upload of the rule object usage ledger ({@code RuleUsageLedgerController}, standing directive
 * {@code cli_parity_for_every_ui_action}). {@code rule-usage-ledger-upload <policyId> <mappingJson|@file> <file>...} sends the
 * same multipart request as the Daily uploads screen, once per file, strictly one after another in the order given: the next request
 * leaves only after the answer to the one before it, as the screen's queue does, because the server holds one upload at a time and the
 * wall-time budget is per upload. A day export that exceeds the limits of one file is split by gateway (origin) and its parts are
 * given together.
 *
 * <p>Each file keeps today's per-file limits and the ledger's supersede rule; the CLI adds no field and prints the server's answer for
 * each file as it came (the server's aiview projection is the output), never the file's content. A refusal that carries an outcome
 * word (409, 413, 422) does not stop the queue; anything else (not logged in, forbidden, busy, a server error) does, and the files
 * after it are reported as not sent. The exit code is 0 only when every file was answered 2xx, 3 when a file was answered 401 or 403,
 * otherwise 1.</p>
 */
final class RuleUsageLedgerCli {

    static final String NAME = "rule-usage-ledger-upload";
    static final String ROUTE = "/api/v2/policy/policies/{id}/rule-usage-ledger/uploads";
    static final String USAGE = NAME + " <policyId> <mappingJson|@file> <file.csv|file.csv.gz>...";
    static final String DESCRIPTION = "upload the files of one day of the rule object usage ledger, one after another in the order given (split a large day by gateway)";

    /** One command. {@code route} is the full path with {@code {id}} for the policy; {@code fields} are the JSON body members, in argument order. */
    private record Command(String name, String method, String route, String[] fields, String description) {
        int args() {
            return 2 + fields.length;
        }

        String usage() {
            StringBuilder out = new StringBuilder(name).append(" <policyId>");
            for (String field : fields) out.append(" <").append(field).append('>');
            return out.toString();
        }
    }

    static final String BASE = "/api/v2/policy/policies/{id}/rule-usage-ledger";
    /** The upload limits setting (rows and decompressed bytes per file): a global route, not per policy, so it is not in the policy table below. */
    static final String SETTINGS_ROUTE = "/api/v2/policy/rule-usage-ledger-settings";
    static final String SETTINGS = "rou-ledger-settings";
    static final String SETTINGS_SET = "rou-ledger-settings-set";
    static final String SETTINGS_SET_USAGE = SETTINGS_SET + " [max_rows=<100000..20000000|default>] [max_bytes=<10000000..1000000000|default>]"
            + " [value_set_retention_days=<1..90|default>] [removal_retention_days=<100..800|default>]"
            + " [unattributable_tolerance_percent=<0..100, two decimals|default>] [value_set_max_entries=<10..1000|default>] [min_value_set_days=<7..90|default>] | default";
    private static final String[] NONE = {};
    private static final String UPLOAD = "rou-ledger-upload";
    private static final String UPLOAD_USAGE = UPLOAD + " <policyId> <file.csv|file.csv.gz> <field=column>...";

    private static final List<Command> COMMANDS = List.of(
            new Command("rou-ledger", "GET", BASE, NONE, "the days held (counts, dates, closed words; uploads of each day with their ids) and what you may manage"),
            new Command("rou-ledger-readiness", "GET", BASE + "/readiness", NONE,
                    "the evidence readiness of a policy: rules with 90 or more covered days, under observation, with no covered day, with no log day, not tied to the ledger (counts and closed words; UNKNOWN carries a reason only)"),
            new Command("rou-ledger-aliases", "GET", BASE + "/gateway-aliases", NONE, "the confirmed gateway aliases of a policy (aiview gets the count only)"),
            new Command("rou-ledger-alias-confirm", "POST", BASE + "/gateway-aliases", new String[] {"logValue", "deviceId"},
                    "confirm that a log gateway value is an enrolled device of the policy (security_admin)"),
            new Command("rou-ledger-alias-remove", "POST", BASE + "/gateway-aliases/remove", new String[] {"aliasId"},
                    "remove one gateway alias (security_admin)"),
            new Command("rou-ledger-upload-delete", "POST", BASE + "/uploads/remove", new String[] {"uploadId"},
                    "delete one uploaded day (resolves DAY_OVERLAP; refused with DAY_SEALED for a sealed day)"),
            new Command("rou-ledger-value-sets-delete", "POST", BASE + "/value-sets/remove", NONE,
                    "delete the observed value sets of a policy on demand (security_admin; daily counts, coverage, rule history and uploads stay; cannot be undone)"));

    private final NexusSessionCli cli;

    RuleUsageLedgerCli(NexusSessionCli cli) {
        this.cli = cli;
    }

    /** The table-driven command names, for the parity test ({@link #NAME}, the multi-file queue, is covered by RuleUsageLedgerCliTest). */
    static List<String> names() {
        List<String> names = new ArrayList<>(COMMANDS.stream().map(Command::name).toList());
        names.add(UPLOAD);
        names.add(SETTINGS);
        names.add(SETTINGS_SET);
        return names;
    }

    static void printUsage() {
        System.out.println("  " + USAGE + "   " + DESCRIPTION);
        for (Command command : COMMANDS) System.out.println("  " + command.usage() + "   " + command.description());
        System.out.println("  " + SETTINGS + "   the upload limits per file (rows, decompressed bytes, and the two fixed caps: distinct rule/value combinations, distinct gateway values; the fixed ones are read-only), the retention windows (observed value sets, removed rules and members) and the evidence thresholds (unattributable-row tolerance in basis points, value-set cap, Observed narrower minimum days), their defaults, bounds and sources");
        System.out.println("  " + SETTINGS_SET_USAGE + "   set any of the limits and retention windows, or default (alone: all four) for the defaults 10 000 000 rows / 1 GB / 90 days / 400 days; lowering a window deletes older rows at the next hourly pass and cannot be undone; the evidence thresholds default to 0 % / 200 ranges / 30 days, each with key=default (the bare default leaves them alone); the long forms --unattributable-tolerance-percent, --value-set-max-entries and --min-value-set-days take the same values (security_admin)");
        System.out.println("  " + UPLOAD_USAGE + "   upload one day of an S1 export; the mapping needs rule, device and time (and source, destination, port, protocol, count)");
    }

    /** @return exit code, or -1 when {@code args[0]} is not one of these commands */
    int run(String[] args) throws IOException, InterruptedException {
        if (args[0].equals(NAME)) return uploadQueue(args);
        if (args[0].equals(UPLOAD)) return upload(args);
        if (args[0].equals(SETTINGS)) {
            if (args.length != 1) throw new IllegalArgumentException("usage: " + SETTINGS);
            return NexusSessionCli.print(cli.call("GET", SETTINGS_ROUTE, null));
        }
        if (args[0].equals(SETTINGS_SET)) return settingsSet(args);
        Command command = COMMANDS.stream().filter(c -> c.name().equals(args[0])).findFirst().orElse(null);
        if (command == null) return -1;
        if (args.length != command.args()) throw new IllegalArgumentException("usage: " + command.usage());
        String route = command.route().replace("{id}", NexusSessionCli.id(args[1]));
        if (command.fields().length == 0) return NexusSessionCli.print(cli.call(command.method(), route, null));
        Map<String, String> body = new LinkedHashMap<>();
        for (int i = 0; i < command.fields().length; i++) body.put(command.fields()[i], args[2 + i]);
        String idField = command.fields()[0];
        if (!idField.equals("logValue")) NexusSessionCli.id(body.get(idField));
        return NexusSessionCli.print(cli.call(command.method(), route, NexusSessionCli.json(body)));
    }

    /**
     * Any subset of {@code max_rows}, {@code max_bytes}, {@code value_set_retention_days}, {@code removal_retention_days},
     * {@code unattributable_tolerance_percent} (sent as {@code unattributable_tolerance_bp}), {@code value_set_max_entries} and
     * {@code min_value_set_days} as {@code key=N|default}, each at most once, as the JSON body the screen sends; {@code default} is the default number, so the stored
     * value ends up at the default. The bare word {@code default} sends all four defaults. The server checks the bounds and answers with
     * the bound it names (and, for a retention window lower than the stored one, a warning that the deletion cannot be undone).
     */
    private int settingsSet(String[] args) throws IOException, InterruptedException {
        String usage = "usage: " + SETTINGS_SET_USAGE;
        args = longFlagsAsKeys(args, usage);
        if (args.length < 2 || args.length > 8) throw new IllegalArgumentException(usage);
        if (args.length == 2 && args[1].equals("default")) {
            return NexusSessionCli.print(cli.call("PUT", SETTINGS_ROUTE,
                    "{\"max_rows\":10000000,\"max_bytes\":1000000000,\"value_set_retention_days\":90,\"removal_retention_days\":400}"));
        }
        Map<String, String> body = new LinkedHashMap<>();
        for (int i = 1; i < args.length; i++) {
            int eq = args[i].indexOf('=');
            if (eq <= 0) throw new IllegalArgumentException(usage);
            String key = args[i].substring(0, eq), value = args[i].substring(eq + 1);
            String defaultValue = switch (key) {
                case "max_rows" -> "10000000";
                case "max_bytes" -> "1000000000";
                case "value_set_retention_days" -> "90";
                case "removal_retention_days" -> "400";
                case "unattributable_tolerance_percent" -> "0";
                case "value_set_max_entries" -> "200";
                case "min_value_set_days" -> "30";
                default -> throw new IllegalArgumentException(usage);
            };
            if (body.containsKey(key.equals("unattributable_tolerance_percent") ? "unattributable_tolerance_bp" : key)) throw new IllegalArgumentException(usage);
            if (key.equals("unattributable_tolerance_percent")) {
                // A percent with at most two decimals becomes whole basis points (hundredths of a percent) by string arithmetic: no float is ever sent.
                body.put("unattributable_tolerance_bp", value.equals("default") ? defaultValue : basisPoints(value, usage));
                continue;
            }
            if (value.equals("default")) value = defaultValue;
            else if (!value.matches("[0-9]{1,12}")) throw new IllegalArgumentException(usage);
            body.put(key, value);
        }
        StringBuilder json = new StringBuilder("{");
        body.forEach((key, value) -> json.append(json.length() > 1 ? "," : "").append('"').append(key).append("\":").append(value));
        return NexusSessionCli.print(cli.call("PUT", SETTINGS_ROUTE, json.append('}').toString()));
    }

    /** {@code 2.5} as {@code 250}: a percent from 0 to 100 with at most two decimals as whole hundredths of a percent. */
    static String basisPoints(String percent, String usage) {
        java.util.regex.Matcher m = java.util.regex.Pattern.compile("([0-9]{1,3})(?:\\.([0-9]{1,2}))?").matcher(percent);
        if (!m.matches()) throw new IllegalArgumentException(usage);
        String fraction = m.group(2) == null ? "00" : (m.group(2) + "0").substring(0, 2);
        int bp = Integer.parseInt(m.group(1)) * 100 + Integer.parseInt(fraction);
        if (bp > 10_000) throw new IllegalArgumentException(usage);
        return Integer.toString(bp);
    }

    /** The long forms {@code --unattributable-tolerance-percent 2.5} / {@code =2.5} (and the two other thresholds) as the {@code key=value} words the verb parses. */
    private static String[] longFlagsAsKeys(String[] args, String usage) {
        java.util.List<String> out = new java.util.ArrayList<>();
        for (int i = 0; i < args.length; i++) {
            String arg = args[i];
            if (i == 0 || !arg.startsWith("--")) { out.add(arg); continue; }
            int eq = arg.indexOf('=');
            String name = (eq < 0 ? arg.substring(2) : arg.substring(2, eq)).replace('-', '_');
            if (!name.equals("unattributable_tolerance_percent") && !name.equals("value_set_max_entries") && !name.equals("min_value_set_days")) {
                throw new IllegalArgumentException(usage);
            }
            String value;
            if (eq >= 0) value = arg.substring(eq + 1);
            else if (i + 1 < args.length) value = args[++i];
            else throw new IllegalArgumentException(usage);
            out.add(name + "=" + value);
        }
        return out.toArray(new String[0]);
    }

    /** One day: a multipart body of the {@code mapping} JSON object first, then the {@code file}, exactly as the screen sends it. */
    private int upload(String[] args) throws IOException, InterruptedException {
        if (args.length < 4) throw new IllegalArgumentException("usage: " + UPLOAD_USAGE);
        Path file = Path.of(args[2]);
        String lower = file.getFileName().toString().toLowerCase(Locale.ROOT);
        if (!lower.endsWith(".csv") && !lower.endsWith(".csv.gz")) throw new IllegalArgumentException("usage: the file is a .csv or .csv.gz");
        if (!Files.isRegularFile(file)) throw new IllegalArgumentException("usage: no such file: " + file);
        Map<String, String> mapping = new LinkedHashMap<>();
        for (int i = 3; i < args.length; i++) {
            int eq = args[i].indexOf('=');
            if (eq <= 0 || eq == args[i].length() - 1) throw new IllegalArgumentException("usage: " + UPLOAD_USAGE);
            mapping.put(args[i].substring(0, eq), args[i].substring(eq + 1));
        }
        String route = (BASE + "/uploads").replace("{id}", NexusSessionCli.id(args[1]));
        NexusSessionCli.Session session = cli.loadSession().orElseThrow(() -> new IllegalArgumentException("not logged in: run 'login <baseUrl> <username>' first"));
        String boundary = "nexus-cli-" + java.util.UUID.randomUUID();
        String name = file.getFileName().toString().replace("\"", "_").replace("\r", "_").replace("\n", "_");
        HttpRequest request = HttpRequest.newBuilder(URI.create(session.baseUrl() + route))
                .header("Cookie", NexusSessionCli.SESSION_COOKIE + "=" + session.cookie()).header("X-CSRF-Token", session.csrf())
                .header("Origin", NexusSessionCli.originOf(session.baseUrl()))
                .header("Content-Type", "multipart/form-data; boundary=" + boundary)
                .POST(HttpRequest.BodyPublishers.concat(
                        HttpRequest.BodyPublishers.ofString("--" + boundary + "\r\nContent-Disposition: form-data; name=\"mapping\"\r\n\r\n"
                                + NexusSessionCli.json(mapping) + "\r\n--" + boundary + "\r\nContent-Disposition: form-data; name=\"file\"; filename=\""
                                + name + "\"\r\nContent-Type: application/octet-stream\r\n\r\n", StandardCharsets.UTF_8),
                        HttpRequest.BodyPublishers.ofFile(file),
                        HttpRequest.BodyPublishers.ofString("\r\n--" + boundary + "--\r\n", StandardCharsets.UTF_8)))
                .build();
        System.err.println("uploading " + Files.size(file) + " bytes");
        return printUpload(cli.client().send(request, HttpResponse.BodyHandlers.ofByteArray()));
    }

    /** Prints the answer as it came; a LIMIT_EXCEEDED refusal that names its limit also gets one plain line with the word, the value in force and what to do next. */
    private static int printUpload(HttpResponse<byte[]> response) {
        int code = NexusSessionCli.print(response);
        if (response.statusCode() == 413) {
            String body = new String(response.body(), StandardCharsets.UTF_8);
            Optional<String> limit = NexusSessionCli.jsonString(body, "limit");
            Matcher value = Pattern.compile("\"limitValue\"\\s*:\\s*([0-9]{1,18})").matcher(body);
            if (limit.isPresent() && value.find()) System.err.println(limitLine(limit.get(), value.group(1)));
        }
        return code;
    }

    /** The one line printed for a file stopped by a limit: the closed word, its value, and the next step (the same words as the Daily uploads screen). */
    static String limitLine(String limit, String value) {
        return "LIMIT_EXCEEDED: limit " + limit + " " + value + " - " + switch (limit) {
            case "ROWS" -> "the file has more than " + value + " rows; split the day by gateway (origin) and upload the parts together";
            case "BYTES" -> "the file is larger than " + value + " bytes decompressed; split the day by gateway (origin) and upload the parts together";
            case "AGGREGATES" -> "the file holds more than " + value + " distinct rule/value combinations (fixed per file); split by gateway or by time of day, each part is counted on its own";
            case "GATEWAY_VALUES" -> "the file names more than " + value + " distinct gateway values (fixed per file); it is probably not one policy's gateways, check the export filter";
            default -> "split this day's export by gateway (origin) and upload the parts together";
        };
    }

    private int uploadQueue(String[] args) throws IOException, InterruptedException {
        if (args.length < 4) throw new IllegalArgumentException("usage: " + USAGE);
        String route = ROUTE.replace("{id}", PathTopologyCli.opaqueId(args[1], USAGE));
        String mapping = PathTopologyCli.jsonBody(args[2], USAGE);
        List<Path> files = new ArrayList<>();
        // Every file is checked before the first is sent, so a typo never leaves half a day uploaded.
        for (int i = 3; i < args.length; i++) {
            Path file = Path.of(args[i]);
            if (!Files.isRegularFile(file)) throw new IllegalArgumentException("usage: no such file: " + file);
            files.add(file);
        }
        NexusSessionCli.Session session = cli.loadSession().orElseThrow(
                () -> new IllegalArgumentException("usage: not logged in: run 'login <baseUrl> <username>' first"));
        int exit = 0;
        boolean halted = false;
        for (int at = 0; at < files.size(); at++) {
            Path file = files.get(at);
            String label = "file " + (at + 1) + " of " + files.size() + " (" + file.getFileName() + ")";
            if (halted) {
                System.err.println(label + ": NOT SENT (an earlier file did not complete)");
                continue;
            }
            System.err.println(label + ": uploading");
            HttpResponse<byte[]> response = cli.client().send(request(session, route, mapping, file), HttpResponse.BodyHandlers.ofByteArray());
            int code = printUpload(response);
            if (code != 0) exit = exit == 3 ? 3 : code;
            int status = response.statusCode();
            if (status / 100 != 2 && status != 409 && status != 413 && status != 422) halted = true;
        }
        return exit;
    }

    private HttpRequest request(NexusSessionCli.Session session, String route, String mapping, Path file) throws IOException {
        String boundary = "nexus-cli-" + UUID.randomUUID();
        HttpRequest.Builder request = HttpRequest.newBuilder(URI.create(session.baseUrl() + route))
                .header("Cookie", NexusSessionCli.SESSION_COOKIE + "=" + session.cookie())
                .header("X-CSRF-Token", session.csrf())
                .header("Origin", NexusSessionCli.originOf(session.baseUrl()))
                .header("Content-Type", "multipart/form-data; boundary=" + boundary);
        if (cli.businessHoursAck()) request.header(NexusSessionCli.BUSINESS_HOURS_ACK_HEADER, "true");
        return request.POST(PathTopologyCli.multipartOfflineCsv(mapping, file, boundary)).build();
    }
}
