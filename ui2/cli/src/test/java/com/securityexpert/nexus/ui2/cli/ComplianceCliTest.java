package com.securityexpert.nexus.ui2.cli;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.sun.net.httpserver.HttpServer;
import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * The six Compliance commands: each read makes exactly its one request on the screen's route (no {@code /api/v2} prefix where
 * the screen has none), prints the server body unchanged and URL-encodes its path argument; {@code compliance-evaluate} sends
 * {@code {}} or the one device id and nothing else; a 404 is printed as the server's answer.
 */
class ComplianceCliTest {

    private static final String BODY = "{\"controls\":[{\"id\":\"CTL-1\"}],\"state\":\"UNKNOWN\"}";

    record Seen(String method, String path, String csrf, String body) {
    }

    private HttpServer serve(List<Seen> seen, int status, byte[] answer) throws Exception {
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/", exchange -> {
            seen.add(new Seen(exchange.getRequestMethod(), exchange.getRequestURI().getRawPath(),
                    exchange.getRequestHeaders().getFirst("X-CSRF-Token"),
                    new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8)));
            exchange.sendResponseHeaders(status, answer.length);
            exchange.getResponseBody().write(answer);
            exchange.close();
        });
        server.start();
        return server;
    }

    private record Out(int exit, String out, String err) {
    }

    private Out run(NexusSessionCli cli, String... args) {
        PrintStream origOut = System.out;
        PrintStream origErr = System.err;
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        ByteArrayOutputStream err = new ByteArrayOutputStream();
        try {
            System.setOut(new PrintStream(out, true, StandardCharsets.UTF_8));
            System.setErr(new PrintStream(err, true, StandardCharsets.UTF_8));
            int exit = cli.run(args);
            return new Out(exit, out.toString(StandardCharsets.UTF_8), err.toString(StandardCharsets.UTF_8));
        } finally {
            System.setOut(origOut);
            System.setErr(origErr);
        }
    }

    private NexusSessionCli loggedIn(Path home, HttpServer server) throws Exception {
        NexusSessionCli cli = new NexusSessionCli(home);
        cli.saveSession(new NexusSessionCli.Session("http://127.0.0.1:" + server.getAddress().getPort(), "opaque-cookie", "csrf-9"));
        return cli;
    }

    @Test
    void everyReadMakesExactlyItsOneRequestAndPrintsTheBodyUnchanged(@TempDir Path home) throws Exception {
        List<Seen> seen = new ArrayList<>();
        HttpServer server = serve(seen, 200, BODY.getBytes(StandardCharsets.UTF_8));
        try {
            NexusSessionCli cli = loggedIn(home, server);
            String[][] commands = {
                    {"compliance"}, {"compliance-firewalls"}, {"compliance-controls"},
                    {"compliance-control", "CTL 1/a"}, {"compliance-device", "dev-1/x y"}};
            for (String[] command : commands) {
                Out result = run(cli, command);
                assertEquals(0, result.exit());
                assertEquals(BODY + System.lineSeparator(), result.out());
                assertTrue(!result.out().contains("opaque-cookie") && !result.err().contains("csrf-9"));
            }
            assertEquals(List.of(
                    "GET /compliance/overview",
                    "GET /api/v2/compliance/firewalls",
                    "GET /compliance/controls",
                    "GET /api/v2/compliance/controls/CTL%201%2Fa",
                    "GET /devices/dev-1%2Fx%20y/compliance"),
                    seen.stream().map(s -> s.method() + " " + s.path()).toList());
        } finally {
            server.stop(0);
        }
    }

    @Test
    void aNotFoundIsPrintedAsTheServersAnswer(@TempDir Path home) throws Exception {
        List<Seen> seen = new ArrayList<>();
        HttpServer server = serve(seen, 404, "{\"error\":\"NOT_FOUND\"}".getBytes(StandardCharsets.UTF_8));
        try {
            Out result = run(loggedIn(home, server), "compliance-control", "CTL-404");
            assertEquals(1, result.exit());
            assertTrue(result.err().contains("HTTP 404") && result.err().contains("NOT_FOUND"));
            assertEquals(1, seen.size());
        } finally {
            server.stop(0);
        }
    }

    @Test
    void evaluateSendsAnEmptyObjectOrTheOneDeviceIdAndNothingElse(@TempDir Path home) throws Exception {
        List<Seen> seen = new ArrayList<>();
        HttpServer server = serve(seen, 200, BODY.getBytes(StandardCharsets.UTF_8));
        try {
            NexusSessionCli cli = loggedIn(home, server);
            Out fleet = run(cli, "compliance-evaluate");
            Out one = run(cli, "compliance-evaluate", "dev-1");
            assertEquals(0, fleet.exit());
            assertEquals(0, one.exit());
            assertTrue(fleet.err().contains("evaluates stored configuration; contacts no device"));
            assertEquals(BODY + System.lineSeparator(), one.out());
            assertEquals(List.of("POST /compliance/evaluate", "POST /compliance/evaluate"),
                    seen.stream().map(s -> s.method() + " " + s.path()).toList());
            assertEquals("{}", seen.get(0).body());
            assertEquals("{\"device_id\":\"dev-1\"}", seen.get(1).body());
            assertEquals("csrf-9", seen.get(1).csrf());
        } finally {
            server.stop(0);
        }
    }

    @Test
    void aWrongArgumentCountOrABlankValueSendsNothingAndExitsTwo(@TempDir Path home) throws Exception {
        List<Seen> seen = new ArrayList<>();
        HttpServer server = serve(seen, 200, "{}".getBytes(StandardCharsets.UTF_8));
        try {
            NexusSessionCli cli = loggedIn(home, server);
            String[][] bad = {
                    {"compliance", "x"}, {"compliance-firewalls", "x"}, {"compliance-controls", "x"},
                    {"compliance-control"}, {"compliance-control", " "}, {"compliance-control", "a", "b"},
                    {"compliance-device"}, {"compliance-device", ""}, {"compliance-device", "a", "b"},
                    {"compliance-evaluate", "a", "b"}, {"compliance-evaluate", " "}};
            for (String[] command : bad) {
                assertEquals(2, run(cli, command).exit(), String.join(" ", command));
            }
            assertTrue(seen.isEmpty());
        } finally {
            server.stop(0);
        }
    }

    @Test
    void theUsageAndTheCommandTableNameEveryCommand() throws Exception {
        PrintStream original = System.out;
        ByteArrayOutputStream captured = new ByteArrayOutputStream();
        try {
            System.setOut(new PrintStream(captured, true, StandardCharsets.UTF_8));
            NexusSessionCli.printUsage();
        } finally {
            System.setOut(original);
        }
        String usage = captured.toString(StandardCharsets.UTF_8);
        String doc = Files.readString(Path.of("..", "..", "docs", "design", "NEXUS_CLI.md"), StandardCharsets.UTF_8);
        for (String name : ComplianceCli.names()) {
            assertTrue(usage.contains("  " + name), "printUsage lists " + name);
            assertTrue(doc.contains("`" + name), "NEXUS_CLI.md has a row for " + name);
        }
    }
}
