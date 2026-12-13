package com.securityexpert.nexus.ui2.cli;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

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
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.TreeSet;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import java.util.stream.Stream;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * CLI parity for Operations > Script Execution (standing directive {@code cli_parity_for_every_ui_action}, backlog
 * {@code script_execution_module}; {@code SCRIPT_EXECUTION_CONTRACT.md} sections 3.5 and 3.6): every request mapping of
 * {@code ScriptExecutionController} under {@code /api/v2/scripts} has an explicit {@code ScriptCli} command, and each
 * command really sends that method and route with CSRF and Origin headers on every non-GET request.
 *
 * <p>The cli module does not depend on the service module, so the controller's mappings are read directly from its
 * source file next to this module.</p>
 */
class ScriptCliParityTest {

    private static final Path CONTROLLER = Path.of("..", "service", "src", "main", "java", "com", "securityexpert",
            "nexus", "ui2", "service", "script", "ScriptExecutionController.java");
    private static final Path CLI_PACKAGE_DIR = Path.of("src", "main", "java", "com", "securityexpert", "nexus", "ui2",
            "cli");
    private static final Pattern MAPPING = Pattern.compile(
            "@(Get|Post|Put|Delete|Patch)Mapping\\(\"(" + Pattern.quote(ScriptCli.BASE) + "[^\"]*)\"\\)");
    private static final Pattern UUID = Pattern.compile("[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}");
    private static final Pattern PATH_VARIABLE = Pattern.compile("\\{[A-Za-z]+}");
    private static final String SCRIPT_ID = "11111111-2222-4333-8444-555555555555";
    private static final String RUN_ID = "66666666-7777-4888-9999-aaaaaaaaaaaa";

    /** The command words of the script surface, named explicitly; a new word is added here, a count is never asserted. */
    private static final Set<String> EXPECTED_COMMAND_WORDS = Set.of("script-list", "script-get", "script-add",
            "script-version-add", "script-set", "script-enable", "script-disable", "script-run", "script-runs",
            "script-run-show", "script-output", "script-schedule-preview", "script-settings", "script-settings-set");

    private record CommandSpec(String expectedPath, String[] args) {
    }

    /** Controller route (path variables normalised to {id}) -> concrete expected path + CLI command line. */
    private static Map<String, CommandSpec> commands(Path scriptFile) {
        Map<String, CommandSpec> table = new LinkedHashMap<>();
        table.put("GET /api/v2/scripts",
                new CommandSpec("/api/v2/scripts", new String[] {"script-list"}));
        table.put("GET /api/v2/scripts/{id}",
                new CommandSpec("/api/v2/scripts/" + SCRIPT_ID, new String[] {"script-get", SCRIPT_ID}));
        table.put("POST /api/v2/scripts",
                new CommandSpec("/api/v2/scripts", new String[] {"script-add", scriptFile.toString()}));
        table.put("POST /api/v2/scripts/{id}/versions",
                new CommandSpec("/api/v2/scripts/" + SCRIPT_ID + "/versions",
                        new String[] {"script-version-add", SCRIPT_ID, scriptFile.toString()}));
        table.put("PATCH /api/v2/scripts/{id}",
                new CommandSpec("/api/v2/scripts/" + SCRIPT_ID,
                        new String[] {"script-set", SCRIPT_ID, "--mail-on-failure-only", "true"}));
        table.put("POST /api/v2/scripts/{id}/enable",
                new CommandSpec("/api/v2/scripts/" + SCRIPT_ID + "/enable", new String[] {"script-enable", SCRIPT_ID}));
        table.put("POST /api/v2/scripts/{id}/disable",
                new CommandSpec("/api/v2/scripts/" + SCRIPT_ID + "/disable", new String[] {"script-disable", SCRIPT_ID}));
        table.put("POST /api/v2/scripts/{id}/run",
                new CommandSpec("/api/v2/scripts/" + SCRIPT_ID + "/run", new String[] {"script-run", SCRIPT_ID}));
        table.put("GET /api/v2/scripts/{id}/runs",
                new CommandSpec("/api/v2/scripts/" + SCRIPT_ID + "/runs", new String[] {"script-runs", SCRIPT_ID}));
        table.put("GET /api/v2/scripts/runs/{id}",
                new CommandSpec("/api/v2/scripts/runs/" + RUN_ID, new String[] {"script-run-show", RUN_ID}));
        table.put("GET /api/v2/scripts/runs/{id}/output",
                new CommandSpec("/api/v2/scripts/runs/" + RUN_ID + "/output", new String[] {"script-output", RUN_ID}));
        table.put("GET /api/v2/scripts/schedule-preview",
                new CommandSpec("/api/v2/scripts/schedule-preview?schedule=0+3+*+*+*",
                        new String[] {"script-schedule-preview", "0 3 * * *"}));
        table.put("GET /api/v2/scripts/settings",
                new CommandSpec("/api/v2/scripts/settings", new String[] {"script-settings"}));
        table.put("PUT /api/v2/scripts/settings",
                new CommandSpec("/api/v2/scripts/settings",
                        new String[] {"script-settings-set", "output_retention_days=7", "catch_up_window_seconds=600",
                                "default_timeout_seconds=120"}));
        return table;
    }

    private static String normalised(String method, String uri) {
        String route = uri.contains("?") ? uri.substring(0, uri.indexOf('?')) : uri;
        return method + " " + UUID.matcher(route).replaceAll("{id}");
    }

    private static List<String> controllerRoutes() throws Exception {
        String source = Files.readString(CONTROLLER, StandardCharsets.UTF_8);
        List<String> routes = new ArrayList<>();
        Matcher mapping = MAPPING.matcher(source);
        while (mapping.find()) {
            String method = mapping.group(1).toUpperCase(Locale.ROOT);
            String path = PATH_VARIABLE.matcher(mapping.group(2)).replaceAll("{id}");
            routes.add(method + " " + path);
        }
        return routes;
    }

    private record Seen(String method, String path, String route, String csrf, String origin, String body) {
    }

    private interface Body {
        void run(NexusSessionCli cli, List<Seen> seen, String expectedOrigin) throws Exception;
    }

    private static void withServer(Path home, String answer, Body body) throws Exception {
        List<Seen> seen = new ArrayList<>();
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/", exchange -> {
            String method = exchange.getRequestMethod();
            String path = exchange.getRequestURI().toString();
            String reqBody = new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8);
            seen.add(new Seen(
                    method,
                    path,
                    normalised(method, path),
                    exchange.getRequestHeaders().getFirst("X-CSRF-Token"),
                    exchange.getRequestHeaders().getFirst("Origin"),
                    reqBody));
            byte[] out = answer.getBytes(StandardCharsets.UTF_8);
            exchange.sendResponseHeaders(200, out.length);
            exchange.getResponseBody().write(out);
            exchange.close();
        });
        server.start();
        try {
            String baseUrl = "http://127.0.0.1:" + server.getAddress().getPort();
            new NexusSessionCli(home).saveSession(new NexusSessionCli.Session(baseUrl, "opaque-cookie", "csrf-9"));
            body.run(new NexusSessionCli(home), seen, baseUrl);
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

    @Test
    @DisplayName("every mapping of ScriptExecutionController has a ScriptCli command that sends that exact method and route")
    void everyControllerRouteHasACliCommand(@TempDir Path home) throws Exception {
        Path scriptFile = home.resolve("nightly_check.sh");
        Files.writeString(scriptFile, "#!/bin/bash\necho ok\n", StandardCharsets.UTF_8);
        Map<String, CommandSpec> table = commands(scriptFile);

        List<String> routes = controllerRoutes();
        assertTrue(routes.containsAll(table.keySet()),
                "ScriptExecutionController lost a route this table names: " + routes);
        assertEquals(routes.size(), new TreeSet<>(routes).size(), "a route is mapped twice: " + routes);
        for (String route : routes) {
            assertTrue(table.containsKey(route),
                    "the controller route " + route + " has no ScriptCli command in this test's mapping table");
        }
        for (String row : table.keySet()) {
            assertTrue(routes.contains(row),
                    "the mapping table names " + row + " but ScriptExecutionController has no such route");
        }

        withServer(home, "{\"ok\":true}", (cli, seen, expectedOrigin) -> {
            for (Map.Entry<String, CommandSpec> row : table.entrySet()) {
                Seen call = one(cli, seen, row.getValue().args());
                assertEquals(row.getKey(), call.route(),
                        "the command for " + row.getKey() + " must send that normalised route");
                assertEquals(row.getValue().expectedPath(), call.path(),
                        "the command for " + row.getKey() + " must send that exact path");
                if ("GET".equals(call.method())) {
                    assertNull(call.csrf(), "GET must not send X-CSRF-Token");
                } else {
                    assertEquals("csrf-9", call.csrf(), "X-CSRF-Token required on " + row.getKey());
                    assertEquals(expectedOrigin, call.origin(), "Origin required on " + row.getKey());
                }
            }
        });
    }

    @Test
    @DisplayName("script-run-show prints the server's masked run detail and notification summary verbatim")
    void scriptRunShowPrintsVerbatimResponse(@TempDir Path home) throws Exception {
        String runDetail = "{\"run_id\":\"" + RUN_ID + "\",\"script_id\":\"" + SCRIPT_ID
                + "\",\"state\":\"SUCCEEDED\",\"outcome\":\"SUCCESS\",\"output_tail\":\"marker=ok\\n\","
                + "\"notification\":{\"syslog\":\"SENT\",\"smtp\":\"SKIPPED_FAILURE_ONLY\"}}";
        PrintStream out = System.out;
        PrintStream err = System.err;
        try {
            withServer(home, runDetail, (cli, seen, expectedOrigin) -> {
                ByteArrayOutputStream stdout = new ByteArrayOutputStream();
                ByteArrayOutputStream stderr = new ByteArrayOutputStream();
                System.setOut(new PrintStream(stdout, true, StandardCharsets.UTF_8));
                System.setErr(new PrintStream(stderr, true, StandardCharsets.UTF_8));
                int code = cli.run(new String[] {"script-run-show", RUN_ID});
                System.setOut(out);
                System.setErr(err);

                assertEquals(0, code);
                assertEquals(1, seen.size());
                assertEquals("GET", seen.get(0).method());
                assertEquals("/api/v2/scripts/runs/" + RUN_ID, seen.get(0).path());
                assertEquals(runDetail, stdout.toString(StandardCharsets.UTF_8).strip());
                assertEquals("", stderr.toString(StandardCharsets.UTF_8));
            });
        } finally {
            System.setOut(out);
            System.setErr(err);
        }
    }

    @Test
    @DisplayName("--mail-on-failure-only serialises notify_mail_on_failure_only on script-add and script-set")
    void mailOnFailureOnlyFlagOnAddAndSet(@TempDir Path home) throws Exception {
        Path scriptFile = home.resolve("nightly_check.sh");
        Files.writeString(scriptFile, "#!/bin/bash\necho ok\n", StandardCharsets.UTF_8);

        withServer(home, "{\"ok\":true}", (cli, seen, expectedOrigin) -> {
            Seen addDefault = one(cli, seen, "script-add", scriptFile.toString(), "--notify", "smtp");
            assertFalse(addDefault.body().contains("notify_mail_on_failure_only"), addDefault.body());

            Seen addTrue = one(cli, seen, "script-add", scriptFile.toString(),
                    "--notify", "smtp", "--mail-on-failure-only", "true");
            assertTrue(addTrue.body().contains("\"notify\":\"smtp\""), addTrue.body());
            assertTrue(addTrue.body().contains("\"notify_mail_on_failure_only\":true"), addTrue.body());
            assertEquals("csrf-9", addTrue.csrf());
            assertEquals(expectedOrigin, addTrue.origin());

            Seen addOn = one(cli, seen, "script-add", scriptFile.toString(),
                    "--mail-on-failure-only", "on");
            assertTrue(addOn.body().contains("\"notify_mail_on_failure_only\":true"), addOn.body());

            Seen addFalse = one(cli, seen, "script-add", scriptFile.toString(),
                    "--mail-on-failure-only", "false");
            assertTrue(addFalse.body().contains("\"notify_mail_on_failure_only\":false"), addFalse.body());

            Seen addOff = one(cli, seen, "script-add", scriptFile.toString(),
                    "--mail-on-failure-only", "off");
            assertTrue(addOff.body().contains("\"notify_mail_on_failure_only\":false"), addOff.body());

            Seen setStandaloneTrue = one(cli, seen, "script-set", SCRIPT_ID, "--mail-on-failure-only", "true");
            assertEquals("PATCH", setStandaloneTrue.method());
            assertEquals("/api/v2/scripts/" + SCRIPT_ID, setStandaloneTrue.path());
            assertEquals("{\"notify_mail_on_failure_only\":true}", setStandaloneTrue.body());
            assertEquals("csrf-9", setStandaloneTrue.csrf());
            assertEquals(expectedOrigin, setStandaloneTrue.origin());

            Seen setStandaloneOff = one(cli, seen, "script-set", SCRIPT_ID, "--mail-on-failure-only", "off");
            assertEquals("{\"notify_mail_on_failure_only\":false}", setStandaloneOff.body());

            Seen setCombinedOn = one(cli, seen, "script-set", SCRIPT_ID,
                    "--notify", "both", "--mail-on-failure-only", "on");
            assertEquals("{\"notify\":\"both\",\"notify_mail_on_failure_only\":true}", setCombinedOn.body());

            Seen setCombinedFalse = one(cli, seen, "script-set", SCRIPT_ID,
                    "--notify", "smtp", "--mail-on-failure-only", "false", "--run-as", "role:operator");
            assertEquals("{\"notify\":\"smtp\",\"notify_mail_on_failure_only\":false,\"run_as\":\"role:operator\"}",
                    setCombinedFalse.body());
        });
    }

    @Test
    @DisplayName("script-settings-set sends the whole number as a JSON integer; the server decides the range")
    void scriptSettingsSetSendsAnInteger(@TempDir Path home) throws Exception {
        withServer(home, "{\"output_retention_days\":365}", (cli, seen, expectedOrigin) -> {
            Seen call = one(cli, seen, "script-settings-set", "output_retention_days=365");
            assertEquals("PUT", call.method());
            assertEquals("/api/v2/scripts/settings", call.path());
            assertEquals("{\"output_retention_days\":365}", call.body());
            // Out-of-range numbers are not judged by the CLI: the server refuses them with the allowed range in the words.
            Seen zero = one(cli, seen, "script-settings-set", "output_retention_days=0");
            assertEquals("{\"output_retention_days\":0}", zero.body());
        });
    }

    @Test
    @DisplayName("script-settings-set sends any subset of the three keys as JSON integers, in a fixed key order")
    void scriptSettingsSetSendsAnySubsetOfTheThreeKeys(@TempDir Path home) throws Exception {
        withServer(home, "{\"catch_up_window_seconds\":600}", (cli, seen, expectedOrigin) -> {
            Seen one = one(cli, seen, "script-settings-set", "catch_up_window_seconds=600");
            assertEquals("PUT", one.method());
            assertEquals("/api/v2/scripts/settings", one.path());
            assertEquals("{\"catch_up_window_seconds\":600}", one.body());

            Seen timeout = one(cli, seen, "script-settings-set", "default_timeout_seconds=120");
            assertEquals("{\"default_timeout_seconds\":120}", timeout.body());

            // all three, given in a different order: the body keeps the fixed order
            Seen all = one(cli, seen, "script-settings-set", "default_timeout_seconds=90",
                    "output_retention_days=14", "catch_up_window_seconds=1800");
            assertEquals("{\"output_retention_days\":14,\"catch_up_window_seconds\":1800,\"default_timeout_seconds\":90}",
                    all.body());

            // a value above the contract ceiling is the server's refusal to make, not the CLI's
            Seen above = one(cli, seen, "script-settings-set", "catch_up_window_seconds=7200");
            assertEquals("{\"catch_up_window_seconds\":7200}", above.body());
        });
    }

    @Test
    @DisplayName("script-settings-set usage names all three keys; help lists them")
    void scriptSettingsSetUsageNamesTheThreeKeys(@TempDir Path home) throws Exception {
        ByteArrayOutputStream err = new ByteArrayOutputStream();
        PrintStream previous = System.err;
        System.setErr(new PrintStream(err, true, StandardCharsets.UTF_8));
        try {
            withServer(home, "{}", (cli, seen, expectedOrigin) -> {
                assertEquals(2, cli.run(new String[] {"script-settings-set"}));
                assertEquals(0, seen.size(), "a usage error sends no request");
            });
        } finally {
            System.setErr(previous);
        }
        String usage = err.toString(StandardCharsets.UTF_8);
        assertTrue(usage.startsWith("usage: script-settings-set"), usage);
        assertTrue(usage.contains("output_retention_days=<1-365>"), usage);
        assertTrue(usage.contains("catch_up_window_seconds=<60-3600>"), usage);
        assertTrue(usage.contains("default_timeout_seconds=<30-3600>"), usage);

        PrintStream out = System.out;
        ByteArrayOutputStream stdout = new ByteArrayOutputStream();
        try {
            System.setOut(new PrintStream(stdout, true, StandardCharsets.UTF_8));
            NexusSessionCli.printUsage();
        } finally {
            System.setOut(out);
        }
        String help = stdout.toString(StandardCharsets.UTF_8);
        assertTrue(help.contains("script-settings-set [output_retention_days=<1-365>] [catch_up_window_seconds=<60-3600>]"), help);
        assertTrue(help.contains("default_timeout_seconds=<30-3600>"), help);
    }

    @Test
    @DisplayName("usage errors exit 2 and send zero HTTP requests")
    void usageErrorsExitTwoWithoutSendingRequests(@TempDir Path home) throws Exception {
        Path scriptFile = home.resolve("nightly_check.sh");
        Files.writeString(scriptFile, "#!/bin/bash\necho ok\n", StandardCharsets.UTF_8);

        List<String[]> bad = List.of(
                // Missing positional arguments or flag values
                new String[] {"script-get"},
                new String[] {"script-run-show"},
                new String[] {"script-runs"},
                new String[] {"script-output"},
                new String[] {"script-enable"},
                new String[] {"script-disable"},
                new String[] {"script-run"},
                new String[] {"script-add"},
                new String[] {"script-add", scriptFile.toString(), "--mail-on-failure-only"},
                new String[] {"script-set"},
                new String[] {"script-set", SCRIPT_ID},
                new String[] {"script-set", SCRIPT_ID, "--mail-on-failure-only"},
                new String[] {"script-version-add"},
                new String[] {"script-version-add", SCRIPT_ID},
                // Extra positional arguments
                new String[] {"script-run-show", RUN_ID, "extra"},
                new String[] {"script-get", SCRIPT_ID, "extra"},
                new String[] {"script-list", SCRIPT_ID, "extra"},
                new String[] {"script-runs", SCRIPT_ID, "extra"},
                new String[] {"script-output", RUN_ID, "extra"},
                new String[] {"script-enable", SCRIPT_ID, "extra"},
                new String[] {"script-disable", SCRIPT_ID, "extra"},
                new String[] {"script-run", SCRIPT_ID, "extra"},
                // Non-opaque IDs
                new String[] {"script-run-show", "bad/id"},
                new String[] {"script-run-show", "id with space"},
                new String[] {"script-get", "bad/id"},
                new String[] {"script-runs", "bad/id"},
                new String[] {"script-output", "bad/id"},
                new String[] {"script-schedule-preview"},
                new String[] {"script-schedule-preview", "0 3 * * *", "extra"},
                // Script settings: no argument, wrong key, non-numeric or fractional value, extra words
                new String[] {"script-settings", "extra"},
                new String[] {"script-settings-set"},
                new String[] {"script-settings-set", "output_retention_days=abc"},
                new String[] {"script-settings-set", "output_retention_days="},
                new String[] {"script-settings-set", "output_retention_days=7.5"},
                new String[] {"script-settings-set", "keep_days=7"},
                new String[] {"script-settings-set", "output_retention_days=7", "extra"},
                new String[] {"script-settings-set", "catch_up_window_seconds=abc"},
                new String[] {"script-settings-set", "catch_up_window_seconds="},
                new String[] {"script-settings-set", "catch_up_window_seconds=600.5"},
                new String[] {"script-settings-set", "default_timeout_seconds=1e3"},
                new String[] {"script-settings-set", "default_timeout_seconds=60", "default_timeout_seconds=90"},
                new String[] {"script-settings-set", "catch_up_window_seconds", "600"},
                new String[] {"script-settings-set", "output_retention_days=7", "catch_up_window_seconds=600",
                        "default_timeout_seconds=60", "extra=1"},
                new String[] {"script-enable", "bad/id"},
                new String[] {"script-disable", "bad/id"},
                new String[] {"script-run", "bad/id"},
                new String[] {"script-set", "bad/id", "--mail-on-failure-only", "true"},
                new String[] {"script-version-add", "bad/id", scriptFile.toString()},
                new String[] {"script-add", scriptFile.toString(), "--script-id", "bad/id"},
                // Invalid boolean values on --mail-on-failure-only
                new String[] {"script-add", scriptFile.toString(), "--mail-on-failure-only", "maybe"},
                new String[] {"script-add", scriptFile.toString(), "--mail-on-failure-only", "2"},
                new String[] {"script-set", SCRIPT_ID, "--mail-on-failure-only", "invalid"},
                new String[] {"script-set", SCRIPT_ID, "--mail-on-failure-only", "2"},
                // --mail-on-failure-only rejected when --script-id switches script-add into version-upload mode
                new String[] {"script-add", scriptFile.toString(), "--script-id", SCRIPT_ID,
                        "--mail-on-failure-only", "true"},
                new String[] {"script-add", scriptFile.toString(), "--mail-on-failure-only", "false",
                        "--script-id", SCRIPT_ID});

        PrintStream err = System.err;
        try {
            withServer(home, "{}", (cli, seen, expectedOrigin) -> {
                for (String[] args : bad) {
                    ByteArrayOutputStream stderr = new ByteArrayOutputStream();
                    System.setErr(new PrintStream(stderr, true, StandardCharsets.UTF_8));
                    int code = cli.run(args);
                    System.setErr(err);
                    String errText = stderr.toString(StandardCharsets.UTF_8);
                    assertEquals(2, code, String.join(" ", args));
                    assertTrue(errText.startsWith("usage: "), "expected usage prefix for " + String.join(" ", args)
                            + ", got: " + errText);
                }
                assertEquals(List.of(), seen, "a usage error must not send any HTTP request");
            });
        } finally {
            System.setErr(err);
        }
    }

    @Test
    @DisplayName("NexusSessionCli.printUsage() lists every ScriptCli name and --mail-on-failure-only, and no name collides")
    void usageListsEveryCommandAndNoNameCollides() throws Exception {
        PrintStream out = System.out;
        ByteArrayOutputStream stdout = new ByteArrayOutputStream();
        try {
            System.setOut(new PrintStream(stdout, true, StandardCharsets.UTF_8));
            NexusSessionCli.printUsage();
        } finally {
            System.setOut(out);
        }
        String usage = stdout.toString(StandardCharsets.UTF_8);

        List<String> names = ScriptCli.names();
        assertTrue(names.containsAll(EXPECTED_COMMAND_WORDS),
                "ScriptCli.names() lost a command word of the explicit set: " + names);
        assertEquals(names.size(), new TreeSet<>(names).size(), "duplicate command name in ScriptCli.names()");
        assertTrue(usage.contains("--mail-on-failure-only <true|false|on|off>"),
                "usage output must document --mail-on-failure-only <true|false|on|off>");

        String scriptCliSource = Files.readString(CLI_PACKAGE_DIR.resolve("ScriptCli.java"), StandardCharsets.UTF_8);
        for (String name : names) {
            assertTrue(name.startsWith("script-"), name);
            assertTrue(usage.contains("  " + name + " ") || usage.contains("  " + name + "\n"),
                    "NexusSessionCli.printUsage() does not list " + name);
            assertTrue(scriptCliSource.contains("case \"" + name + "\""),
                    "ScriptCli.run switch does not handle " + name);
        }

        String sessionDispatch = Files.readString(CLI_PACKAGE_DIR.resolve("NexusSessionCli.java"),
                StandardCharsets.UTF_8);
        for (String name : names) {
            assertFalse(sessionDispatch.contains("case \"" + name + "\""),
                    name + " collides with a case in NexusSessionCli.java");
        }

        List<Path> siblings;
        try (Stream<Path> files = Files.list(CLI_PACKAGE_DIR)) {
            siblings = files
                    .filter(Files::isRegularFile)
                    .filter(p -> p.getFileName().toString().endsWith("Cli.java"))
                    .filter(p -> !p.getFileName().toString().equals("ScriptCli.java"))
                    .sorted()
                    .toList();
        }
        assertFalse(siblings.isEmpty(), "expected sibling *Cli.java files in " + CLI_PACKAGE_DIR);
        for (Path sibling : siblings) {
            String source = Files.readString(sibling, StandardCharsets.UTF_8);
            for (String name : names) {
                assertFalse(source.contains("case \"" + name + "\""),
                        name + " collides with a command in " + sibling.getFileName());
            }
        }
        for (String name : names) {
            assertFalse(PolicyCli.names().contains(name), name + " collides with a command in PolicyCli");
        }
    }

    /** The seven flags of a new script that a new version cannot carry, with a valid value each, plus --mail-on-failure-only. */
    private static final List<String[]> NEW_SCRIPT_ONLY = List.of(
            new String[] {"--name", "nightly-check"},
            new String[] {"--schedule", "0 2 * * *"},
            new String[] {"--enabled", "on"},
            new String[] {"--timeout", "600"},
            new String[] {"--egress", "192.0.2.10:443"},
            new String[] {"--notify", "syslog"},
            new String[] {"--mail-on-failure-only", "true"},
            new String[] {"--run-as", "role:operator"});

    private static String[] concat(String[] head, String[]... tails) {
        List<String> all = new ArrayList<>(List.of(head));
        for (String[] tail : tails) {
            all.addAll(List.of(tail));
        }
        return all.toArray(new String[0]);
    }

    @Test
    @DisplayName("script-add --script-id refuses every flag a new version cannot carry, names it and script-set, and sends nothing")
    void scriptAddWithScriptIdRefusesFlagsItCannotApply(@TempDir Path home) throws Exception {
        Path scriptFile = home.resolve("nightly_check.sh");
        Files.writeString(scriptFile, "#!/bin/bash\necho ok\n", StandardCharsets.UTF_8);
        String[] head = {"script-add", scriptFile.toString(), "--script-id", SCRIPT_ID};

        List<String[]> lines = new ArrayList<>();
        List<List<String>> expectedNamed = new ArrayList<>();
        for (String[] flag : NEW_SCRIPT_ONLY) {
            lines.add(concat(head, flag));
            expectedNamed.add(List.of(flag[0]));
        }
        // together, and with the flag before --script-id and next to the allowed ones
        lines.add(concat(head, NEW_SCRIPT_ONLY.toArray(new String[0][])));
        expectedNamed.add(NEW_SCRIPT_ONLY.stream().map(f -> f[0]).toList());
        lines.add(concat(new String[] {"script-add", scriptFile.toString(), "--schedule", "0 2 * * *"},
                new String[] {"--script-id", SCRIPT_ID}, new String[] {"--kind", "sh"}));
        expectedNamed.add(List.of("--schedule"));
        lines.add(concat(head, new String[] {"--credential-refs", "cred-ref-1"}, new String[] {"--name", "x"},
                new String[] {"--timeout", "30"}));
        expectedNamed.add(List.of("--name", "--timeout"));

        PrintStream err = System.err;
        try {
            withServer(home, "{}", (cli, seen, expectedOrigin) -> {
                for (int n = 0; n < lines.size(); n++) {
                    String[] args = lines.get(n);
                    ByteArrayOutputStream stderr = new ByteArrayOutputStream();
                    System.setErr(new PrintStream(stderr, true, StandardCharsets.UTF_8));
                    int code = cli.run(args);
                    System.setErr(err);
                    String text = stderr.toString(StandardCharsets.UTF_8);
                    String where = String.join(" ", args);
                    assertEquals(2, code, where);
                    assertTrue(text.startsWith("usage: "), where + " -> " + text);
                    assertTrue(text.contains("script-set " + SCRIPT_ID), where + " -> " + text);
                    for (String flag : expectedNamed.get(n)) {
                        assertTrue(text.contains(flag), where + " must name " + flag + " -> " + text);
                    }
                    for (String[] other : NEW_SCRIPT_ONLY) {
                        if (!expectedNamed.get(n).contains(other[0])) {
                            assertFalse(text.contains(other[0] + " ") || text.contains(other[0] + "\n"),
                                    where + " must not name " + other[0] + " -> " + text);
                        }
                    }
                }
                assertEquals(List.of(), seen, "a refused command line must not send any HTTP request");
            });
        } finally {
            System.setErr(err);
        }
    }

    @Test
    @DisplayName("script-add --script-id with --kind and --credential-refs still posts exactly those fields to /versions")
    void scriptAddWithScriptIdKeepsKindAndCredentialRefs(@TempDir Path home) throws Exception {
        Path scriptFile = home.resolve("run.v2");
        Files.writeString(scriptFile, "echo ok\n", StandardCharsets.UTF_8);
        String base64 = java.util.Base64.getEncoder().encodeToString("echo ok\n".getBytes(StandardCharsets.UTF_8));
        withServer(home, "{\"ok\":true}", (cli, seen, expectedOrigin) -> {
            Seen call = one(cli, seen, "script-add", scriptFile.toString(), "--script-id", SCRIPT_ID,
                    "--kind", "sh", "--credential-refs", "cred-ref-1,cred-ref-2");
            assertEquals("POST", call.method());
            assertEquals("/api/v2/scripts/" + SCRIPT_ID + "/versions", call.path());
            assertEquals("{\"file_name\":\"run.v2\",\"content_base64\":\"" + base64 + "\",\"kind\":\"sh\","
                    + "\"credential_refs\":[\"cred-ref-1\",\"cred-ref-2\"]}", call.body());
            assertEquals("csrf-9", call.csrf());
            assertEquals(expectedOrigin, call.origin());

            Seen plain = one(cli, seen, "script-add", scriptFile.toString(), "--script-id", SCRIPT_ID);
            assertEquals("{\"file_name\":\"run.v2\",\"content_base64\":\"" + base64 + "\"}", plain.body());
        });
    }

    private static final String OFF_LINE =
            "disabled: 1 script has its schedule off (next_five_fires preview does not fire)";

    private static String stdoutOf(Path home, String answer, String... args) throws Exception {
        PrintStream out = System.out;
        String[] printed = new String[1];
        try {
            withServer(home, answer, (cli, seen, expectedOrigin) -> {
                ByteArrayOutputStream stdout = new ByteArrayOutputStream();
                System.setOut(new PrintStream(stdout, true, StandardCharsets.UTF_8));
                int code = cli.run(args);
                System.setOut(out);
                assertEquals(0, code, String.join(" ", args));
                printed[0] = stdout.toString(StandardCharsets.UTF_8);
            });
        } finally {
            System.setOut(out);
        }
        return printed[0];
    }

    @Test
    @DisplayName("every command that answers one script labels a disabled script's schedule preview as off")
    void oneScriptAnswersLabelADisabledScript(@TempDir Path home) throws Exception {
        Path scriptFile = home.resolve("nightly_check.sh");
        Files.writeString(scriptFile, "#!/bin/bash\necho ok\n", StandardCharsets.UTF_8);
        String disabled = "{\"script_id\":\"" + SCRIPT_ID + "\",\"name\":\"paused-check\",\"enabled\":false,"
                + "\"schedule\":\"0 2 * * *\",\"next_five_fires\":[\"2026-12-14T02:00:00Z\"]}";
        String enabled = "{\"script_id\":\"" + SCRIPT_ID + "\",\"name\":\"active-check\",\"enabled\":true,"
                + "\"schedule\":\"0 2 * * *\",\"next_five_fires\":[\"2026-12-14T02:00:00Z\"]}";
        List<String[]> commands = List.of(
                new String[] {"script-disable", SCRIPT_ID},
                new String[] {"script-set", SCRIPT_ID, "--enabled", "off"},
                new String[] {"script-get", SCRIPT_ID},
                new String[] {"script-add", scriptFile.toString(), "--enabled", "off"},
                new String[] {"script-add", scriptFile.toString(), "--script-id", SCRIPT_ID},
                new String[] {"script-version-add", SCRIPT_ID, scriptFile.toString()});
        for (String[] command : commands) {
            assertEquals(disabled + "\n" + OFF_LINE + "\n", stdoutOf(home, disabled, command), String.join(" ", command));
        }
        for (String[] command : List.of(new String[] {"script-enable", SCRIPT_ID},
                new String[] {"script-set", SCRIPT_ID, "--enabled", "on"},
                new String[] {"script-get", SCRIPT_ID},
                new String[] {"script-add", scriptFile.toString(), "--enabled", "on"})) {
            assertEquals(enabled + "\n", stdoutOf(home, enabled, command), String.join(" ", command));
        }
        // an answer that carries no enabled key says nothing
        assertEquals("{\"ok\":true}\n", stdoutOf(home, "{\"ok\":true}", "script-get", SCRIPT_ID));
    }

    @Test
    @DisplayName("a one-script answer counts only the script's own enabled flag, never one nested in versions or text")
    void oneScriptAnswerIgnoresNestedEnabledFlags(@TempDir Path home) throws Exception {
        String nestedOnly = "{\"script_id\":\"" + SCRIPT_ID + "\",\"enabled\":true,\"versions\":["
                + "{\"version\":1,\"enabled\":false},{\"version\":2,\"enabled\":false}],"
                + "\"warnings\":[\"echoed \\\"enabled\\\":false\"]}";
        assertEquals(nestedOnly + "\n", stdoutOf(home, nestedOnly, "script-get", SCRIPT_ID));

        String ownAndNested = "{\"script_id\":\"" + SCRIPT_ID + "\",\"versions\":["
                + "{\"version\":1,\"enabled\":false},{\"version\":2,\"enabled\":false}],"
                + "\"enabled\" : false,\"next_five_fires\":[]}";
        assertEquals(ownAndNested + "\n" + OFF_LINE + "\n", stdoutOf(home, ownAndNested, "script-get", SCRIPT_ID));
    }

    @Test
    @DisplayName("script-list output is unchanged: it counts every disabled script of the answer")
    void scriptListIsUnchanged(@TempDir Path home) throws Exception {
        String list = "{\"scripts\":[{\"script_id\":\"" + SCRIPT_ID + "\",\"enabled\":false},"
                + "{\"script_id\":\"22222222-3333-4444-8555-666666666666\",\"enabled\":false}]}";
        assertEquals(list + "\ndisabled: 2 scripts have their schedule off (next_five_fires preview does not fire)\n",
                stdoutOf(home, list, "script-list"));
        String single = "{\"script_id\":\"" + SCRIPT_ID + "\",\"enabled\":false}";
        assertEquals(single + "\n" + OFF_LINE + "\n", stdoutOf(home, single, "script-list", SCRIPT_ID));
    }

    @Test
    @DisplayName("the usage text names the --run-as roles of the server's allowlist, never an actor")
    void usageNamesTheRunAsRoles() {
        PrintStream out = System.out;
        ByteArrayOutputStream stdout = new ByteArrayOutputStream();
        try {
            System.setOut(new PrintStream(stdout, true, StandardCharsets.UTF_8));
            NexusSessionCli.printUsage();
        } finally {
            System.setOut(out);
        }
        String usage = stdout.toString(StandardCharsets.UTF_8);
        String roles = String.join("|", com.securityexpert.nexus.ui2.platform.ScriptExecutionJob.RUN_AS_ALLOWLIST);
        assertEquals(roles, ScriptCli.RUN_AS_ROLES);
        assertTrue(roles.contains("role:operator") && roles.contains("role:viewer") && roles.contains("role:replay_viewer"), roles);
        assertTrue(usage.contains("[--run-as <" + roles + ">] [--script-id <id>]"), usage);
        assertTrue(usage.contains("[--run-as <" + roles + ">]\n"), usage);
        assertFalse(usage.contains("--run-as <actor>"), usage);
        assertTrue(usage.contains("script-set <scriptId> ..."), usage);
    }
}
