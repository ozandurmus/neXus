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
 * CLI parity for the Reports screen (standing directive {@code cli_parity_for_every_ui_action}, backlog
 * {@code zone_matrix_delivery}): every request mapping of {@code ReportsController} has a {@code ReportsCli} command, and
 * the command really sends that method and route. The mapping table below is explicit; a route with no command fails with
 * its path, and a table row with no route fails too, so the two cannot drift.
 *
 * <p>The cli module does not depend on the service module, so the controller's mappings are read from its source file next
 * to this module. The controller writes its routes as {@code BASE + "/..."}.</p>
 */
class ReportsCliParityTest {

    private static final Path CONTROLLER = Path.of("..", "service", "src", "main", "java", "com", "securityexpert", "nexus", "ui2", "service", "report",
            "ReportsController.java");
    private static final Pattern BASE_CONSTANT = Pattern.compile("private static final String BASE = \"([^\"]+)\";");
    private static final Pattern MAPPING = Pattern.compile("@(Get|Post|Put|Delete|Patch)Mapping\\(BASE \\+ \"([^\"]*)\"\\)");
    private static final Pattern UUID = Pattern.compile("[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}");
    private static final Pattern PATH_VARIABLE = Pattern.compile("\\{[A-Za-z]+}");
    private static final String RUN = "11111111-2222-4333-8444-555555555555";
    private static final String ZM01 = "{\"template_id\":\"ZM-01\",\"from\":\"2026-11-01\",\"to\":\"2026-11-29\",\"projection\":\"MASKED\","
            + "\"format\":\"PDF\",\"policy_id\":\"POL-ALPHA\",\"outcome\":\"VIOLATION\",\"include_blocks_appendix\":true}";

    /** Controller route (path variables written {id}) -> the command line that must reach it. */
    private static Map<String, String[]> commands() {
        Map<String, String[]> table = new LinkedHashMap<>();
        table.put("GET /catalogue", new String[] {"report-catalogue"});
        table.put("POST /preview", new String[] {"report-preview", ZM01});
        table.put("POST /runs", new String[] {"report-generate", ZM01});
        table.put("GET /runs", new String[] {"report-runs"});
        table.put("GET /runs/{id}", new String[] {"report-run", RUN});
        table.put("GET /runs/{id}/download", new String[] {"report-download", RUN, "<dest>"});
        table.put("GET /settings", new String[] {"report-settings"});
        table.put("PUT /settings", new String[] {"report-settings-set", "retention_days=7"});
        return table;
    }

    private static String normalised(String method, String uri) {
        String route = uri.contains("?") ? uri.substring(0, uri.indexOf('?')) : uri;
        return method + " " + UUID.matcher(route.substring(ReportsCli.BASE.length())).replaceAll("{id}");
    }

    private static List<String> controllerRoutes() throws Exception {
        String source = Files.readString(CONTROLLER, StandardCharsets.UTF_8);
        Matcher base = BASE_CONSTANT.matcher(source);
        assertTrue(base.find(), "the controller has no BASE constant");
        assertEquals(ReportsCli.BASE, base.group(1), "ReportsCli.BASE must be the controller's base path");
        List<String> routes = new ArrayList<>();
        Matcher mapping = MAPPING.matcher(source);
        while (mapping.find()) {
            routes.add(mapping.group(1).toUpperCase() + " " + PATH_VARIABLE.matcher(mapping.group(2)).replaceAll("{id}"));
        }
        return routes;
    }

    /** What the local server saw: method + route, the raw query, the CSRF header, the body. */
    private record Seen(String route, String query, String csrf, String body) {}

    private interface Body {
        void run(NexusSessionCli cli, List<Seen> seen) throws Exception;
    }

    private static void withServer(Path home, int status, byte[] answer, Body body) throws Exception {
        List<Seen> seen = new ArrayList<>();
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/", exchange -> {
            String uri = exchange.getRequestURI().toString();
            String sent = new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8);
            seen.add(new Seen(normalised(exchange.getRequestMethod(), uri), exchange.getRequestURI().getRawQuery(),
                    exchange.getRequestHeaders().getFirst("X-CSRF-Token"), sent));
            exchange.sendResponseHeaders(status, answer.length);
            exchange.getResponseBody().write(answer);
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

    private static void withServer(Path home, String answer, Body body) throws Exception {
        withServer(home, 200, answer.getBytes(StandardCharsets.UTF_8), body);
    }

    private static Seen one(NexusSessionCli cli, List<Seen> seen, String... args) {
        seen.clear();
        assertEquals(0, cli.run(args), String.join(" ", args));
        assertEquals(1, seen.size(), String.join(" ", args));
        return seen.get(0);
    }

    @Test
    @DisplayName("every route of the reports controller has a CLI command that sends that method and route, with the CSRF header on every write")
    void everyScreenRouteHasACliCommand(@TempDir Path home) throws Exception {
        Map<String, String[]> table = commands();
        List<String> routes = controllerRoutes();
        assertFalse(routes.isEmpty(), "no request mapping found in the controller source");
        assertEquals(routes.size(), new TreeSet<>(routes).size(), "a route is mapped twice: " + routes);
        for (String route : routes) {
            assertTrue(table.containsKey(route), "the controller route " + route + " has no ReportsCli command in this test's mapping table");
        }
        for (String row : table.keySet()) {
            assertTrue(routes.contains(row), "the mapping table names " + row + " but the controller has no such route");
        }
        withServer(home, "{\"ok\":true}", (cli, seen) -> {
            for (Map.Entry<String, String[]> row : table.entrySet()) {
                String[] args = row.getValue().clone();
                for (int i = 0; i < args.length; i++) {
                    if (args[i].equals("<dest>")) args[i] = home.resolve("out.bin").toString();
                }
                Seen call = one(cli, seen, args);
                assertEquals(row.getKey(), call.route(), "the command for " + row.getKey() + " must send exactly that route");
                if (!row.getKey().startsWith("GET ")) assertEquals("csrf-9", call.csrf(), "a POST must carry the session's CSRF token: " + row.getKey());
            }
        });
    }

    @Test
    @DisplayName("queries and bodies are passed through byte for byte, including the ZM-01 parameters")
    void queriesAndBodies(@TempDir Path home) throws Exception {
        Path file = home.resolve("request.json");
        String json = "{ \"template_id\" : \"ZM-01\",\n \"policy_id\":\"POL-ALPHA\", \"outcome\":\"GAP\", \"include_blocks_appendix\":false, \"unknown_field\":1 }";
        Files.writeString(file, json);
        withServer(home, "{\"ok\":true}", (cli, seen) -> {
            assertNull(one(cli, seen, "report-catalogue").query());
            assertNull(one(cli, seen, "report-runs").query());
            assertEquals("limit=25", one(cli, seen, "report-runs", "25").query());
            assertEquals("limit=50&template=ZM-01&state=FAILED&before=abc-_123",
                    one(cli, seen, "report-runs", "--before", "abc-_123", "--state", "FAILED", "--template", "ZM-01", "--limit", "50").query());
            assertEquals("template=RPT-03", one(cli, seen, "report-runs", "--template", "RPT-03").query());
            assertEquals("limit=7&state=SUCCEEDED", one(cli, seen, "report-runs", "7", "--state", "SUCCEEDED").query());
            Seen detail = one(cli, seen, "report-run", RUN);
            assertNull(detail.query());
            assertEquals("", detail.body());

            Seen preview = one(cli, seen, "report-preview", ZM01);
            assertEquals(ZM01, preview.body());
            assertTrue(preview.body().contains("\"policy_id\":\"POL-ALPHA\"") && preview.body().contains("\"outcome\":\"VIOLATION\"")
                    && preview.body().contains("\"include_blocks_appendix\":true"));
            assertEquals(ZM01, one(cli, seen, "report-generate", ZM01).body());
            assertEquals(json, one(cli, seen, "report-generate", "@" + file).body());
            assertEquals(json, one(cli, seen, "report-preview", "@" + file).body());
        });
    }

    @Test
    @DisplayName("report-settings-set sends the number as given (the server holds the bounds) and default asks the server for its default first")
    void settingsSet(@TempDir Path home) throws Exception {
        withServer(home, "{\"retention_days\":30,\"default_days\":30,\"min_days\":1,\"max_days\":365}", (cli, seen) -> {
            Seen set = one(cli, seen, "report-settings-set", "retention_days=7");
            assertEquals("PUT /settings", set.route());
            assertEquals("{\"retention_days\":7}", set.body());
            assertEquals("csrf-9", set.csrf());
            // outside the server's bounds: still sent, the server refuses it with its own words
            assertEquals("{\"retention_days\":366}", one(cli, seen, "report-settings-set", "retention_days=366").body());
            assertEquals("{\"retention_days\":0}", one(cli, seen, "report-settings-set", "retention_days=0").body());
            seen.clear();
            assertEquals(0, cli.run(new String[] {"report-settings-set", "retention_days=default"}));
            assertEquals(List.of("GET /settings", "PUT /settings"), seen.stream().map(Seen::route).toList());
            assertEquals("{\"retention_days\":30}", seen.get(1).body());
            assertEquals("", one(cli, seen, "report-settings").body());
        });
        // a server that does not name its default: nothing is written
        withServer(home, "{\"retention_days\":30}", (cli, seen) -> {
            assertEquals(2, cli.run(new String[] {"report-settings-set", "retention_days=default"}));
            assertEquals(List.of("GET /settings"), seen.stream().map(Seen::route).toList());
        });
    }

    @Test
    @DisplayName("the POL-01 proposal and queue parameters reach the routes byte for byte, in every file format")
    void policyReportBodiesArePassedThrough(@TempDir Path home) throws Exception {
        String proposal = "{\"template_id\":\"POL-01\",\"proposal_id\":\"aaaaaaaa-2222-4333-8444-555555555555\",\"projection\":\"MASKED\",\"format\":\"XLSX\"}";
        String queue = "{ \"template_id\":\"POL-01\", \"policy_id\":\"POL-ALPHA\", \"finding_queue\":\"unused\", \"unused_days\":365, \"format\":\"CSV\" }";
        Path file = home.resolve("pol01.json");
        Files.writeString(file, queue);
        withServer(home, "{\"ok\":true}", (cli, seen) -> {
            Seen generated = one(cli, seen, "report-generate", proposal);
            assertEquals("POST /runs", generated.route());
            assertEquals(proposal, generated.body());
            assertEquals(queue, one(cli, seen, "report-generate", "@" + file).body());
            Seen previewed = one(cli, seen, "report-preview", queue);
            assertEquals("POST /preview", previewed.route());
            assertEquals(queue, previewed.body());
        });
    }

    @Test
    @DisplayName("usage errors, including a malformed run id, exit 2 and send nothing")
    void usageErrorsSendNothing(@TempDir Path home) throws Exception {
        String dest = home.resolve("never.bin").toString();
        List<String[]> bad = List.of(
                new String[] {"report-catalogue", "extra"},
                new String[] {"report-runs", "many"},
                new String[] {"report-runs", "-1"},
                new String[] {"report-runs", "10", "extra"},
                new String[] {"report-runs", "--template"},
                new String[] {"report-runs", "--bogus", "x"},
                new String[] {"report-runs", "--limit", "many"},
                new String[] {"report-runs", "5", "--limit", "6"},
                new String[] {"report-run"},
                new String[] {"report-run", "not-an-id"},
                new String[] {"report-run", "../runs"},
                new String[] {"report-run", RUN + "/download"},
                new String[] {"report-run", "ABCDEFAB-2222-4333-8444-555555555555"},
                new String[] {"report-preview"},
                new String[] {"report-preview", ZM01, "extra"},
                new String[] {"report-generate"},
                new String[] {"report-settings", "extra"},
                new String[] {"report-settings-set"},
                new String[] {"report-settings-set", "retention_days"},
                new String[] {"report-settings-set", "retention_days=abc"},
                new String[] {"report-settings-set", "retention_days=-1"},
                new String[] {"report-settings-set", "retention_days=7.5"},
                new String[] {"report-settings-set", "retention_days="},
                new String[] {"report-settings-set", "days=7"},
                new String[] {"report-settings-set", "retention_days=7", "extra"},
                new String[] {"report-download"},
                new String[] {"report-download", RUN},
                new String[] {"report-download", "not-an-id", dest},
                new String[] {"report-download", RUN + "?x=1", dest},
                new String[] {"report-download", RUN, dest, "extra"});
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
                assertFalse(Files.exists(Path.of(dest)));
            });
        } finally {
            System.setErr(err);
        }
    }

    @Test
    @DisplayName("report-download writes the streamed bytes to the destination")
    void downloadWritesTheBytes(@TempDir Path home) throws Exception {
        byte[] report = new byte[4096];
        for (int i = 0; i < report.length; i++) report[i] = (byte) (i * 31 + 7);
        Path dest = home.resolve("report.pdf");
        PrintStream out = System.out;
        try {
            withServer(home, 200, report, (cli, seen) -> {
                ByteArrayOutputStream stdout = new ByteArrayOutputStream();
                System.setOut(new PrintStream(stdout, true, StandardCharsets.UTF_8));
                int code = cli.run(new String[] {"report-download", RUN, dest.toString()});
                System.setOut(out);
                assertEquals(0, code);
                assertEquals("GET /runs/{id}/download", seen.get(0).route());
                assertArrayEquals(report, Files.readAllBytes(dest));
            });
        } finally {
            System.setOut(out);
        }
    }

    @Test
    @DisplayName("a 4xx answer is printed as the server sent it, exits non-zero, and a failed download writes no file")
    void serverRefusalsAreTheOutput(@TempDir Path home) throws Exception {
        String refusal = "{\"code\":\"BLOCKS_NOT_PERMITTED\",\"message\":\"The blocks appendix needs the RAW projection\"}";
        Path dest = home.resolve("refused.pdf");
        PrintStream err = System.err;
        try {
            withServer(home, 403, refusal.getBytes(StandardCharsets.UTF_8), (cli, seen) -> {
                for (String[] args : List.of(new String[] {"report-generate", ZM01}, new String[] {"report-preview", ZM01},
                        new String[] {"report-catalogue"}, new String[] {"report-runs"}, new String[] {"report-run", RUN},
                        new String[] {"report-download", RUN, dest.toString()})) {
                    ByteArrayOutputStream stderr = new ByteArrayOutputStream();
                    System.setErr(new PrintStream(stderr, true, StandardCharsets.UTF_8));
                    int code = cli.run(args);
                    System.setErr(err);
                    assertNotEquals(0, code, args[0]);
                    assertTrue(stderr.toString(StandardCharsets.UTF_8).contains(refusal), args[0]);
                }
                assertFalse(Files.exists(dest), "a refused download must not create the destination");
            });
        } finally {
            System.setErr(err);
        }
    }

    @Test
    @DisplayName("the CLI prints the server's answer verbatim and adds nothing (run id and state of a started run)")
    void outputIsTheServersAnswerOnly(@TempDir Path home) throws Exception {
        String started = "{\"run_id\":\"" + RUN + "\",\"state\":\"QUEUED\"}";
        PrintStream out = System.out;
        try {
            withServer(home, 202, started.getBytes(StandardCharsets.UTF_8), (cli, seen) -> {
                for (String[] args : List.of(new String[] {"report-generate", ZM01}, new String[] {"report-run", RUN}, new String[] {"report-runs"})) {
                    ByteArrayOutputStream stdout = new ByteArrayOutputStream();
                    System.setOut(new PrintStream(stdout, true, StandardCharsets.UTF_8));
                    int code = cli.run(args);
                    System.setOut(out);
                    assertEquals(0, code, args[0]);
                    assertEquals(started, stdout.toString(StandardCharsets.UTF_8).strip(), args[0]);
                }
            });
        } finally {
            System.setOut(out);
        }
    }
}
