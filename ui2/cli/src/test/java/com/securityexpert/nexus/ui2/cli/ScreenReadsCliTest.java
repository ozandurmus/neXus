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
 * {@code cluster-member-diff} and {@code job-window}: each makes exactly its one GET on the screen's route and prints the server
 * body unchanged (no verdict of its own); the path argument is URL-encoded; a wrong argument count sends nothing.
 */
class ScreenReadsCliTest {

    private static final String BODY = "{\"differences\":[{\"class\":\"MEMBER_SPECIFIC\"}]}";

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
    void eachReadMakesExactlyItsOneRequestAndPrintsTheBodyUnchanged(@TempDir Path home) throws Exception {
        List<Seen> seen = new ArrayList<>();
        HttpServer server = serve(seen, 200, BODY.getBytes(StandardCharsets.UTF_8));
        try {
            NexusSessionCli cli = loggedIn(home, server);
            for (String[] command : new String[][] {{"cluster-member-diff", "cl/FW-TANGO-04 pair"}, {"job-window"}}) {
                Out result = run(cli, command);
                assertEquals(0, result.exit());
                assertEquals(BODY + System.lineSeparator(), result.out());
            }
            assertEquals(List.of("GET /clusters/cl%2FFW-TANGO-04%20pair/member-diff", "GET /api/v2/job-window"),
                    seen.stream().map(s -> s.method() + " " + s.path()).toList());
        } finally {
            server.stop(0);
        }
    }

    @Test
    void aServerRefusalIsPrintedWithItsExitCode(@TempDir Path home) throws Exception {
        for (int[] pair : new int[][] {{404, 1}, {403, 3}}) {
            List<Seen> seen = new ArrayList<>();
            HttpServer server = serve(seen, pair[0], "{\"error\":\"REFUSED\"}".getBytes(StandardCharsets.UTF_8));
            try {
                Out result = run(loggedIn(home, server), "cluster-member-diff", "cl-1");
                assertEquals(pair[1], result.exit());
                assertTrue(result.err().contains("REFUSED"));
            } finally {
                server.stop(0);
            }
        }
    }

    @Test
    void aWrongArgumentCountSendsNothingAndExitsTwo(@TempDir Path home) throws Exception {
        List<Seen> seen = new ArrayList<>();
        HttpServer server = serve(seen, 200, "{}".getBytes(StandardCharsets.UTF_8));
        try {
            NexusSessionCli cli = loggedIn(home, server);
            String[][] bad = {{"cluster-member-diff"}, {"cluster-member-diff", " "}, {"cluster-member-diff", "a", "b"}, {"job-window", "x"}};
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
        for (String name : ScreenReadsCli.names()) {
            assertTrue(usage.contains("  " + name), "printUsage lists " + name);
            assertTrue(doc.contains("`" + name), "NEXUS_CLI.md has a row for " + name);
        }
    }
}
