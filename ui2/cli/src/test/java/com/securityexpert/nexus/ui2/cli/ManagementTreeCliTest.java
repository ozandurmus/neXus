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
 * {@code management-tree} and {@code management-tree-ack}: the read makes exactly one request and prints the body unchanged
 * (a 404 is the server's answer); the write sends exactly {@code token}, {@code acknowledge}, {@code reason}, only with
 * {@code --yes}, and a malformed command sends nothing.
 */
class ManagementTreeCliTest {

    private static final String BODY = "{\"domains\":[],\"counts\":{}}";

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
    void theReadMakesOneRequestWithAnEncodedDeviceAndPrintsTheBodyUnchanged(@TempDir Path home) throws Exception {
        List<Seen> seen = new ArrayList<>();
        HttpServer server = serve(seen, 200, BODY.getBytes(StandardCharsets.UTF_8));
        try {
            Out result = run(loggedIn(home, server), "management-tree", "dev 1/x");
            assertEquals(0, result.exit());
            assertEquals(BODY + System.lineSeparator(), result.out());
            assertEquals(List.of("GET /devices/dev%201%2Fx/management-tree"), seen.stream().map(s -> s.method() + " " + s.path()).toList());
        } finally {
            server.stop(0);
        }
    }

    @Test
    void aNotAManagementServerAnswerIsPrintedAsItComes(@TempDir Path home) throws Exception {
        for (String command : new String[] {"management-tree", "management-tree-ack"}) {
            List<Seen> seen = new ArrayList<>();
            HttpServer server = serve(seen, 404, "{\"error\":\"NOT_A_MANAGEMENT_SERVER\"}".getBytes(StandardCharsets.UTF_8));
            try {
                NexusSessionCli cli = loggedIn(home, server);
                Out result = "management-tree".equals(command)
                        ? run(cli, command, "dev-1")
                        : run(cli, command, "dev-1", "tok-1", "yes", "Known appliance", "--yes");
                assertEquals(1, result.exit());
                assertTrue(result.err().contains("HTTP 404") && result.err().contains("NOT_A_MANAGEMENT_SERVER"));
                assertEquals(1, seen.size());
            } finally {
                server.stop(0);
            }
        }
    }

    @Test
    void ackWithYesPostsExactlyTheThreeFields(@TempDir Path home) throws Exception {
        List<Seen> seen = new ArrayList<>();
        HttpServer server = serve(seen, 200, "{\"ok\":true}".getBytes(StandardCharsets.UTF_8));
        try {
            NexusSessionCli cli = loggedIn(home, server);
            assertEquals(0, run(cli, "management-tree-ack", "dev-1", "tok/1", "yes", "Known \"lab\" appliance", "--yes").exit());
            assertEquals(0, run(cli, "management-tree-ack", "dev-1", "tok/1", "no", "Decommissioned", "--yes").exit());
            assertEquals(List.of("POST /devices/dev-1/management-tree/acknowledge", "POST /devices/dev-1/management-tree/acknowledge"),
                    seen.stream().map(s -> s.method() + " " + s.path()).toList());
            assertEquals("{\"token\":\"tok/1\",\"acknowledge\":true,\"reason\":\"Known \\\"lab\\\" appliance\"}", seen.get(0).body());
            assertEquals("{\"token\":\"tok/1\",\"acknowledge\":false,\"reason\":\"Decommissioned\"}", seen.get(1).body());
            assertEquals("csrf-9", seen.get(0).csrf());
        } finally {
            server.stop(0);
        }
    }

    @Test
    void ackWithoutYesPrintsADryRunAndMakesNoCall(@TempDir Path home) throws Exception {
        List<Seen> seen = new ArrayList<>();
        HttpServer server = serve(seen, 200, "{}".getBytes(StandardCharsets.UTF_8));
        try {
            Out result = run(loggedIn(home, server), "management-tree-ack", "dev-1", "tok-1", "yes", "Known appliance");
            assertEquals(2, result.exit());
            assertTrue(result.out().contains("DRY RUN") && result.out().contains("POST /devices/dev-1/management-tree/acknowledge")
                    && result.out().contains("\"acknowledge\":true"));
            assertTrue(result.err().contains("nothing was sent"));
            assertTrue(seen.isEmpty());
        } finally {
            server.stop(0);
        }
    }

    @Test
    void aBlankReasonAnUnknownWordOrAMissingArgumentMakesNoCall(@TempDir Path home) throws Exception {
        List<Seen> seen = new ArrayList<>();
        HttpServer server = serve(seen, 200, "{}".getBytes(StandardCharsets.UTF_8));
        try {
            NexusSessionCli cli = loggedIn(home, server);
            String[][] bad = {
                    {"management-tree-ack", "dev-1", "tok-1", "yes", "", "--yes"},
                    {"management-tree-ack", "dev-1", "tok-1", "yes", "   ", "--yes"},
                    {"management-tree-ack", "dev-1", "tok-1", "true", "Reason", "--yes"},
                    {"management-tree-ack", "dev-1", "tok-1", "YES", "Reason", "--yes"},
                    {"management-tree-ack", "dev-1", "tok-1", "yes", "--yes"},
                    {"management-tree-ack", "dev-1", "tok-1"},
                    {"management-tree-ack", "dev-1", "", "yes", "Reason", "--yes"},
                    {"management-tree-ack", " ", "tok-1", "yes", "Reason", "--yes"},
                    {"management-tree-ack", "dev-1", "tok-1", "yes", "Reason", "extra", "--yes"},
                    {"management-tree"}, {"management-tree", " "}, {"management-tree", "a", "b"}};
            for (String[] command : bad) {
                assertEquals(2, run(cli, command).exit(), String.join("|", command));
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
        for (String name : ManagementTreeCli.names()) {
            assertTrue(usage.contains("  " + name), "printUsage lists " + name);
            assertTrue(doc.contains("`" + name), "NEXUS_CLI.md has a row for " + name);
        }
    }
}
