package com.securityexpert.nexus.ui2.cli;

import static org.junit.jupiter.api.Assertions.*;

import com.sun.net.httpserver.HttpServer;
import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.TreeSet;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * CLI parity for the rule object usage ledger screen (standing directive {@code cli_parity_for_every_ui_action}): every mapping of
 * {@code RuleUsageLedgerController} has a named command, and the command really sends that method, route, body and CSRF token. The
 * mapping table is explicit; a route with no command fails with its path, and a table row with no route fails too, so the two cannot
 * drift. The cli module does not depend on the service module, so the controller's mappings are read from its source file.
 */
class RuleUsageLedgerCliParityTest {

    private static final Path CONTROLLER = Path.of("..", "service", "src", "main", "java", "com", "securityexpert", "nexus", "ui2", "service", "policy",
            "RuleUsageLedgerController.java");
    private static final Pattern MAPPING = Pattern.compile("@(Get|Post|Put|Delete|Patch)Mapping\\((?:path = )?BASE(?: \\+ \"([^\"]*)\")?");
    private static final Pattern MAPPING_OF_PATH = Pattern.compile("@(Get|Post|Put|Delete|Patch)Mapping\\(\"([^\"]*)\"\\)");
    private static final Pattern UUID = Pattern.compile("[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}");
    private static final String BASE = "/api/v2/policy/policies/{id}/rule-usage-ledger";
    private static final String POLICY = "11111111-2222-4333-8444-555555555555";
    private static final String ALIAS = "66666666-7777-4888-9999-aaaaaaaaaaaa";
    private static final String UPLOAD = "bbbbbbbb-cccc-4ddd-8eee-ffffffffffff";

    /** Controller route (the policy written {id}) -> the command line that must reach it; the upload is built per test (it needs a file). */
    private static Map<String, String[]> commands(Path csv) {
        Map<String, String[]> table = new LinkedHashMap<>();
        table.put("GET " + BASE, new String[] {"rou-ledger", POLICY});
        table.put("GET " + BASE + "/gateway-aliases", new String[] {"rou-ledger-aliases", POLICY});
        table.put("POST " + BASE + "/gateway-aliases", new String[] {"rou-ledger-alias-confirm", POLICY, "GW-LOG-1", "device-synthetic-1"});
        table.put("POST " + BASE + "/gateway-aliases/remove", new String[] {"rou-ledger-alias-remove", POLICY, ALIAS});
        table.put("POST " + BASE + "/uploads", new String[] {"rou-ledger-upload", POLICY, csv.toString(), "rule=rule", "device=gw", "time=first"});
        table.put("POST " + BASE + "/uploads/remove", new String[] {"rou-ledger-upload-delete", POLICY, UPLOAD});
        table.put("POST " + BASE + "/value-sets/remove", new String[] {"rou-ledger-value-sets-delete", POLICY});
        return table;
    }

    private static final Path SETTINGS_CONTROLLER = Path.of("..", "service", "src", "main", "java", "com", "securityexpert", "nexus", "ui2", "service", "policy",
            "RuleUsageLedgerSettingsController.java");
    private static final String SETTINGS_PATH = "/api/v2/policy/rule-usage-ledger-settings";
    private static final Pattern SETTINGS_MAPPING = Pattern.compile("@(Get|Post|Put|Delete|Patch)Mapping\\(PATH\\)");

    /** The settings controller's route (global, no policy id) -> the command line that must reach it. */
    private static Map<String, String[]> settingsCommands() {
        Map<String, String[]> table = new LinkedHashMap<>();
        table.put("GET " + SETTINGS_PATH, new String[] {"rou-ledger-settings"});
        table.put("PUT " + SETTINGS_PATH, new String[] {"rou-ledger-settings-set", "max_rows=2000000", "max_bytes=50000000"});
        return table;
    }

    private static List<String> controllerRoutes() throws Exception {
        List<String> routes = new ArrayList<>();
        Matcher mapping = MAPPING.matcher(Files.readString(CONTROLLER, StandardCharsets.UTF_8));
        while (mapping.find()) routes.add(mapping.group(1).toUpperCase() + " " + BASE + (mapping.group(2) == null ? "" : mapping.group(2)));
        return routes;
    }

    private record Seen(String route, String contentType, String body, String csrf) {}

    private interface Body {
        void run(NexusSessionCli cli, List<Seen> seen) throws Exception;
    }

    private static void withServer(Path home, String answer, Body body) throws Exception {
        withServer(home, 200, answer, body);
    }

    private static void withServer(Path home, int status, String answer, Body body) throws Exception {
        List<Seen> seen = new ArrayList<>();
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/", exchange -> {
            String sent = new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8);
            String uri = exchange.getRequestURI().toString();
            seen.add(new Seen(exchange.getRequestMethod() + " " + UUID.matcher(uri).replaceAll("{id}"), exchange.getRequestHeaders().getFirst("Content-Type"), sent,
                    exchange.getRequestHeaders().getFirst("X-CSRF-Token")));
            byte[] out = answer.getBytes(StandardCharsets.UTF_8);
            exchange.sendResponseHeaders(status, out.length);
            exchange.getResponseBody().write(out);
            exchange.close();
        });
        server.start();
        try {
            new NexusSessionCli(home).saveSession(new NexusSessionCli.Session("http://127.0.0.1:" + server.getAddress().getPort(), "opaque-cookie", "csrf-9"));
            body.run(new NexusSessionCli(home), seen);
        } finally {
            server.stop(0);
        }
    }

    private static Seen one(NexusSessionCli cli, List<Seen> seen, String... args) {
        seen.clear();
        assertEquals(0, cli.run(args), String.join(" ", args));
        assertEquals(1, seen.size(), String.join(" ", args));
        return seen.get(0);
    }

    private static Path csv(Path home) throws Exception {
        Path file = home.resolve("day.csv");
        Files.writeString(file, "rule,gw,first\nRULE-SYNTH-1,GW-LOG-1,2026-11-20T01:00:00Z\n");
        return file;
    }

    @Test
    @DisplayName("every mapping of the ledger controller has a CLI command that sends that method and route; a route with no command fails")
    void everyScreenRouteHasACliCommand(@TempDir Path home) throws Exception {
        Map<String, String[]> table = commands(csv(home));
        List<String> routes = controllerRoutes();
        assertEquals(7, routes.size(), "the controller's mapping count changed; extend RuleUsageLedgerCli and this table: " + routes);
        assertEquals(routes.size(), new TreeSet<>(routes).size(), "a route is mapped twice: " + routes);
        for (String route : routes) assertTrue(table.containsKey(route), "the controller route " + route + " has no command in this test's mapping table");
        for (String row : table.keySet()) assertTrue(routes.contains(row), "the mapping table names " + row + " but the controller has no such route");
        withServer(home, "{\"ok\":true}", (cli, seen) -> {
            for (Map.Entry<String, String[]> row : table.entrySet()) {
                Seen request = one(cli, seen, row.getValue());
                assertEquals(row.getKey(), request.route(), "the command for " + row.getKey() + " must send exactly that method and route");
                if (!row.getKey().startsWith("GET ")) assertEquals("csrf-9", request.csrf(), row.getKey() + " must carry the session's CSRF token");
            }
        });
    }

    @Test
    @DisplayName("a command with no route fails: every command name is reached by the mapping table and listed in the usage text")
    void everyCommandHasARoute(@TempDir Path home) throws Exception {
        PrintStream out = System.out;
        ByteArrayOutputStream stdout = new ByteArrayOutputStream();
        try {
            System.setOut(new PrintStream(stdout, true, StandardCharsets.UTF_8));
            NexusSessionCli.printUsage();
        } finally {
            System.setOut(out);
        }
        String usage = stdout.toString(StandardCharsets.UTF_8);
        List<String> names = RuleUsageLedgerCli.names();
        assertEquals(names.size(), new TreeSet<>(names).size(), "duplicate command name");
        List<String> routed = new ArrayList<>();
        for (String[] line : commands(csv(home)).values()) routed.add(line[0]);
        routed.add("rou-ledger-readiness"); // its route is the one of RuleUsageLedgerReadinessController (see readinessCommandReachesItsOwnControllerRoute)
        for (String[] line : settingsCommands().values()) routed.add(line[0]);
        assertEquals(new TreeSet<>(routed), new TreeSet<>(names), "a command has no route in the table, or a table row has no command");
        for (String name : names) assertTrue(usage.contains("  " + name + " "), "the usage text does not list " + name);
        Path sources = Path.of("src", "main", "java", "com", "securityexpert", "nexus", "ui2", "cli");
        for (String other : List.of("NexusSessionCli", "PolicyCli", "PolicyOpsCli", "ZonesMatrixCli", "CutoverCli", "ScriptCli", "StaticRouteCli", "FailoverCli",
                "SupportBundleCli", "SanitizerCli")) {
            String source = Files.readString(sources.resolve(other + ".java"));
            for (String name : names) {
                assertFalse(source.contains("case \"" + name + "\""), name + " is already a command of " + other);
                assertFalse(source.contains("new Command(\"" + name + "\""), name + " is already a command of " + other);
            }
        }
    }

    @Test
    @DisplayName("the bodies are the screen's JSON; the upload sends the mapping part first, then the file")
    void bodies(@TempDir Path home) throws Exception {
        Path csv = csv(home);
        withServer(home, "{\"ok\":true}", (cli, seen) -> {
            assertEquals("{\"logValue\":\"GW-LOG-1\",\"deviceId\":\"device-synthetic-1\"}",
                    one(cli, seen, "rou-ledger-alias-confirm", POLICY, "GW-LOG-1", "device-synthetic-1").body());
            assertEquals("{\"aliasId\":\"" + ALIAS + "\"}", one(cli, seen, "rou-ledger-alias-remove", POLICY, ALIAS).body());
            assertEquals("{\"uploadId\":\"" + UPLOAD + "\"}", one(cli, seen, "rou-ledger-upload-delete", POLICY, UPLOAD).body());
            assertEquals("", one(cli, seen, "rou-ledger-value-sets-delete", POLICY).body());
            Seen upload = one(cli, seen, "rou-ledger-upload", POLICY, csv.toString(), "rule=rule", "device=gw", "time=first");
            assertTrue(upload.contentType().startsWith("multipart/form-data; boundary="));
            int mapping = upload.body().indexOf("name=\"mapping\""), file = upload.body().indexOf("name=\"file\"");
            assertTrue(mapping >= 0 && file > mapping, "the mapping part comes before the file part");
            assertTrue(upload.body().contains("{\"rule\":\"rule\",\"device\":\"gw\",\"time\":\"first\"}"));
            assertTrue(upload.body().contains("RULE-SYNTH-1"));
        });
    }

    @Test
    @DisplayName("rou-ledger-readiness sends GET to the route of the readiness controller and prints the body as it came")
    void readinessCommandReachesItsOwnControllerRoute(@TempDir Path home) throws Exception {
        Path controller = Path.of("..", "service", "src", "main", "java", "com", "securityexpert", "nexus", "ui2", "service", "policy", "RuleUsageLedgerReadinessController.java");
        String source = Files.readString(controller, StandardCharsets.UTF_8);
        Matcher mapping = MAPPING_OF_PATH.matcher(source);
        List<String> routes = new ArrayList<>();
        while (mapping.find()) routes.add(mapping.group(1).toUpperCase() + " " + mapping.group(2));
        assertEquals(List.of("GET " + BASE + "/readiness"), routes, "the readiness controller's mappings changed; extend RuleUsageLedgerCli");
        PrintStream out = System.out;
        ByteArrayOutputStream stdout = new ByteArrayOutputStream();
        withServer(home, "{\"state\":\"UNKNOWN\",\"reason\":\"LEDGER_UNREADABLE\"}", (cli, seen) -> {
            try {
                System.setOut(new PrintStream(stdout, true, StandardCharsets.UTF_8));
                Seen request = one(cli, seen, "rou-ledger-readiness", POLICY);
                assertEquals(routes.get(0), request.route());
                assertEquals("", request.body());
            } finally {
                System.setOut(out);
            }
        });
        assertTrue(stdout.toString(StandardCharsets.UTF_8).contains("\"reason\":\"LEDGER_UNREADABLE\""), "the body is printed as it came");
    }

    @Test
    @DisplayName("usage errors exit 2 and send nothing")
    void usageErrorsSendNothing(@TempDir Path home) throws Exception {
        Path csv = csv(home);
        Path txt = home.resolve("day.txt");
        Files.writeString(txt, "x");
        List<String[]> bad = List.of(
                new String[] {"rou-ledger"},
                new String[] {"rou-ledger", "not-an-id"},
                new String[] {"rou-ledger", POLICY, "extra"},
                new String[] {"rou-ledger-aliases"},
                new String[] {"rou-ledger-readiness"},
                new String[] {"rou-ledger-readiness", "not-an-id"},
                new String[] {"rou-ledger-readiness", POLICY, "extra"},
                new String[] {"rou-ledger-alias-confirm", POLICY, "GW-LOG-1"},
                new String[] {"rou-ledger-alias-remove", POLICY},
                new String[] {"rou-ledger-alias-remove", POLICY, "not-an-id"},
                new String[] {"rou-ledger-upload-delete", POLICY},
                new String[] {"rou-ledger-upload-delete", POLICY, "not-an-id"},
                new String[] {"rou-ledger-upload-delete", POLICY, UPLOAD, "extra"},
                new String[] {"rou-ledger-value-sets-delete"},
                new String[] {"rou-ledger-value-sets-delete", POLICY, "extra"},
                new String[] {"rou-ledger-upload", POLICY},
                new String[] {"rou-ledger-upload", POLICY, csv.toString()},
                new String[] {"rou-ledger-upload", POLICY, csv.toString(), "norule"},
                new String[] {"rou-ledger-upload", POLICY, txt.toString(), "rule=rule"},
                new String[] {"rou-ledger-upload", POLICY, home.resolve("missing.csv").toString(), "rule=rule"});
        PrintStream err = System.err;
        try {
            withServer(home, "{}", (cli, seen) -> {
                for (String[] args : bad) {
                    ByteArrayOutputStream stderr = new ByteArrayOutputStream();
                    System.setErr(new PrintStream(stderr, true, StandardCharsets.UTF_8));
                    int code = cli.run(args);
                    System.setErr(err);
                    assertEquals(2, code, String.join(" ", args));
                    assertTrue(stderr.toString(StandardCharsets.UTF_8).startsWith("usage: ") || stderr.toString(StandardCharsets.UTF_8).contains("opaque"), String.join(" ", args));
                }
                assertEquals(List.of(), seen, "a usage error must not reach the server");
            });
        } finally {
            System.setErr(err);
        }
    }

    @Test
    @DisplayName("a refusal of the server (DAY_SEALED) is printed as received and exits 1; the CLI adds nothing")
    void aRefusalIsThePrintedAnswer(@TempDir Path home) throws Exception {
        PrintStream err = System.err;
        try {
            withServer(home, 409, "{\"error\":\"DAY_SEALED\"}", (cli, seen) -> {
                ByteArrayOutputStream stderr = new ByteArrayOutputStream();
                System.setErr(new PrintStream(stderr, true, StandardCharsets.UTF_8));
                int code = cli.run(new String[] {"rou-ledger-upload-delete", POLICY, UPLOAD});
                System.setErr(err);
                assertEquals(1, code);
                assertEquals("HTTP 409: {\"error\":\"DAY_SEALED\"}", stderr.toString(StandardCharsets.UTF_8).strip());
            });
        } finally {
            System.setErr(err);
        }
    }

    @Test
    @DisplayName("every mapping of the settings controller has a CLI command that sends that method and route, with the screen's JSON")
    void everySettingsRouteHasACliCommand(@TempDir Path home) throws Exception {
        List<String> routes = new ArrayList<>();
        Matcher mapping = SETTINGS_MAPPING.matcher(Files.readString(SETTINGS_CONTROLLER, StandardCharsets.UTF_8));
        while (mapping.find()) routes.add(mapping.group(1).toUpperCase() + " " + SETTINGS_PATH);
        assertEquals(new TreeSet<>(List.of("GET " + SETTINGS_PATH, "PUT " + SETTINGS_PATH)), new TreeSet<>(routes),
            "the settings controller's mappings changed; extend RuleUsageLedgerCli and this test: " + routes);
        assertEquals(new TreeSet<>(routes), new TreeSet<>(settingsCommands().keySet()));
        withServer(home, "{\"ok\":true}", (cli, seen) -> {
            for (Map.Entry<String, String[]> row : settingsCommands().entrySet()) {
                Seen request = one(cli, seen, row.getValue());
                assertEquals(row.getKey(), request.route());
                if (!row.getKey().startsWith("GET ")) assertEquals("csrf-9", request.csrf());
            }
            assertEquals("{\"max_rows\":2000000,\"max_bytes\":50000000}", one(cli, seen, "rou-ledger-settings-set", "max_rows=2000000", "max_bytes=50000000").body());
            assertEquals("{\"max_rows\":3000000}", one(cli, seen, "rou-ledger-settings-set", "max_rows=3000000").body());
            assertEquals("{\"max_bytes\":80000000,\"max_rows\":10000000}", one(cli, seen, "rou-ledger-settings-set", "max_bytes=80000000", "max_rows=default").body());
            assertEquals("{\"max_bytes\":1000000000}", one(cli, seen, "rou-ledger-settings-set", "max_bytes=default").body());
            assertEquals("{\"max_rows\":10000000,\"max_bytes\":1000000000,\"value_set_retention_days\":90,\"removal_retention_days\":400}",
                    one(cli, seen, "rou-ledger-settings-set", "default").body(), "the bare default form means all four defaults");
            assertEquals("{\"value_set_retention_days\":30}", one(cli, seen, "rou-ledger-settings-set", "value_set_retention_days=30").body());
            assertEquals("{\"removal_retention_days\":150}", one(cli, seen, "rou-ledger-settings-set", "removal_retention_days=150").body());
            assertEquals("{\"value_set_retention_days\":90,\"removal_retention_days\":400}",
                    one(cli, seen, "rou-ledger-settings-set", "value_set_retention_days=default", "removal_retention_days=default").body());
            assertEquals("{\"max_rows\":2000000,\"max_bytes\":50000000,\"value_set_retention_days\":7,\"removal_retention_days\":100}",
                    one(cli, seen, "rou-ledger-settings-set", "max_rows=2000000", "max_bytes=50000000", "value_set_retention_days=7", "removal_retention_days=100").body(),
                    "any subset with the limits in one call");
            // The evidence thresholds: the percent becomes whole basis points by string arithmetic (no float is sent), the long forms are the same words.
            assertEquals("{\"unattributable_tolerance_bp\":250}", one(cli, seen, "rou-ledger-settings-set", "unattributable_tolerance_percent=2.5").body());
            assertEquals("{\"unattributable_tolerance_bp\":5}", one(cli, seen, "rou-ledger-settings-set", "unattributable_tolerance_percent=0.05").body());
            assertEquals("{\"unattributable_tolerance_bp\":10000}", one(cli, seen, "rou-ledger-settings-set", "unattributable_tolerance_percent=100").body());
            assertEquals("{\"unattributable_tolerance_bp\":0,\"value_set_max_entries\":200,\"min_value_set_days\":30}",
                    one(cli, seen, "rou-ledger-settings-set", "unattributable_tolerance_percent=default", "value_set_max_entries=default", "min_value_set_days=default").body());
            assertEquals("{\"unattributable_tolerance_bp\":150,\"value_set_max_entries\":500,\"min_value_set_days\":14}",
                    one(cli, seen, "rou-ledger-settings-set", "--unattributable-tolerance-percent", "1.5", "--value-set-max-entries=500", "--min-value-set-days", "14").body(),
                    "the long forms take the value after a space or an equals sign");
            assertEquals("{\"max_rows\":2000000,\"unattributable_tolerance_bp\":100}",
                    one(cli, seen, "rou-ledger-settings-set", "max_rows=2000000", "unattributable_tolerance_percent=1").body(), "limits and thresholds in one call");
            assertEquals("", one(cli, seen, "rou-ledger-settings").body());
        });
    }

    @Test
    @DisplayName("settings usage errors exit 2 and send nothing; a server bound refusal is printed as received")
    void settingsUsageErrorsSendNothing(@TempDir Path home) throws Exception {
        List<String[]> bad = List.of(
                new String[] {"rou-ledger-settings", "extra"},
                new String[] {"rou-ledger-settings-set"},
                new String[] {"rou-ledger-settings-set", "2000000"},
                new String[] {"rou-ledger-settings-set", "max_rows=abc"},
                new String[] {"rou-ledger-settings-set", "max_rows=-5"},
                new String[] {"rou-ledger-settings-set", "max_rows=1.5"},
                new String[] {"rou-ledger-settings-set", "max_other=5"},
                new String[] {"rou-ledger-settings-set", "max_aggregates=600000"},
                new String[] {"rou-ledger-settings-set", "max_rows=200000", "max_gateway_values=2000"},
                new String[] {"rou-ledger-settings-set", "max_aggregates=default"},
                new String[] {"rou-ledger-settings-set", "max_rows=200000", "max_rows=300000"},
                new String[] {"rou-ledger-settings-set", "max_rows=200000", "max_bytes=20000000", "extra"},
                new String[] {"rou-ledger-settings-set", "value_set_retention_days=abc"},
                new String[] {"rou-ledger-settings-set", "removal_retention_days=-1"},
                new String[] {"rou-ledger-settings-set", "removal_retention_days=1.5"},
                new String[] {"rou-ledger-settings-set", "value_set_retention_days=30", "value_set_retention_days=40"},
                new String[] {"rou-ledger-settings-set", "retention_days=30"},
                new String[] {"rou-ledger-settings-set", "max_rows=200000", "max_bytes=20000000", "value_set_retention_days=30", "removal_retention_days=150", "max_rows=1"},
                new String[] {"rou-ledger-settings-set", "default", "extra"},
                new String[] {"rou-ledger-settings-set", "unattributable_tolerance_percent=100.01"},
                new String[] {"rou-ledger-settings-set", "unattributable_tolerance_percent=1.234"},
                new String[] {"rou-ledger-settings-set", "unattributable_tolerance_percent=-1"},
                new String[] {"rou-ledger-settings-set", "unattributable_tolerance_percent=abc"},
                new String[] {"rou-ledger-settings-set", "unattributable_tolerance_percent=1", "unattributable_tolerance_percent=2"},
                new String[] {"rou-ledger-settings-set", "value_set_max_entries=1.5"},
                new String[] {"rou-ledger-settings-set", "min_value_set_days=-3"},
                new String[] {"rou-ledger-settings-set", "--min-value-set-days"},
                new String[] {"rou-ledger-settings-set", "--max-rows", "5"});
        PrintStream err = System.err;
        try {
            withServer(home, "{}", (cli, seen) -> {
                for (String[] args : bad) {
                    ByteArrayOutputStream stderr = new ByteArrayOutputStream();
                    System.setErr(new PrintStream(stderr, true, StandardCharsets.UTF_8));
                    int code = cli.run(args);
                    System.setErr(err);
                    assertEquals(2, code, String.join(" ", args));
                    assertTrue(stderr.toString(StandardCharsets.UTF_8).startsWith("usage: "), String.join(" ", args));
                }
                assertEquals(List.of(), seen, "a usage error must not reach the server");
            });
            ByteArrayOutputStream stderr = new ByteArrayOutputStream();
            withServer(home, 400, "{\"error\":\"INVALID_MAX_ROWS: max_rows must be a whole number from 100000 to 20000000 rows\"}", (cli, seen) -> {
                System.setErr(new PrintStream(stderr, true, StandardCharsets.UTF_8));
                int code = cli.run(new String[] {"rou-ledger-settings-set", "max_rows=5"});
                System.setErr(err);
                assertEquals(1, code);
            });
            assertTrue(stderr.toString(StandardCharsets.UTF_8).startsWith("HTTP 400: "), stderr.toString(StandardCharsets.UTF_8));
        } finally {
            System.setErr(err);
        }
    }
}
