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
 * {@code manager-reads}, {@code manager-reads-pause} and {@code manager-reads-resume}: the routes of the screen, a write only
 * with {@code --yes}, one manager or {@code all}, running jobs cancelled unless {@code --keep-running}.
 */
class ManagerReadsCliTest {

    record Seen(String method, String path, String body) {
    }

    private HttpServer serve(List<Seen> seen) throws Exception {
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/", exchange -> {
            seen.add(new Seen(exchange.getRequestMethod(), exchange.getRequestURI().getRawPath(),
                    new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8)));
            byte[] answer = "{}".getBytes(StandardCharsets.UTF_8);
            exchange.sendResponseHeaders(200, answer.length);
            exchange.getResponseBody().write(answer);
            exchange.close();
        });
        server.start();
        return server;
    }

    private int run(NexusSessionCli cli, String... args) {
        PrintStream out = System.out;
        PrintStream err = System.err;
        try {
            System.setOut(new PrintStream(new ByteArrayOutputStream(), true, StandardCharsets.UTF_8));
            System.setErr(new PrintStream(new ByteArrayOutputStream(), true, StandardCharsets.UTF_8));
            return cli.run(args);
        } finally {
            System.setOut(out);
            System.setErr(err);
        }
    }

    private NexusSessionCli loggedIn(Path home, HttpServer server) throws Exception {
        NexusSessionCli cli = new NexusSessionCli(home);
        cli.saveSession(new NexusSessionCli.Session("http://127.0.0.1:" + server.getAddress().getPort(), "opaque-cookie", "csrf-9"));
        return cli;
    }

    @Test
    void stateReadPauseAndResumeUseTheScreensRoutes(@TempDir Path home) throws Exception {
        List<Seen> seen = new ArrayList<>();
        HttpServer server = serve(seen);
        try {
            NexusSessionCli cli = loggedIn(home, server);
            assertEquals(0, run(cli, "manager-reads"));
            assertEquals(0, run(cli, "manager-reads-pause", "dev-1", "Policy clone at night", "--yes"));
            assertEquals(0, run(cli, "manager-reads-pause", "all", "Policy clone at night", "--keep-running", "--yes"));
            assertEquals(0, run(cli, "manager-reads-resume", "dev-1", "--yes"));
            assertEquals(0, run(cli, "manager-reads-resume", "all", "--yes"));
            assertEquals(List.of(
                    new Seen("GET", "/api/v2/manager-reads", ""),
                    new Seen("POST", "/api/v2/manager-reads/pause",
                            "{\"device_id\":\"dev-1\",\"reason\":\"Policy clone at night\",\"cancel_running\":true}"),
                    new Seen("POST", "/api/v2/manager-reads/pause",
                            "{\"all\":true,\"reason\":\"Policy clone at night\",\"cancel_running\":false}"),
                    new Seen("POST", "/api/v2/manager-reads/resume", "{\"device_id\":\"dev-1\"}"),
                    new Seen("POST", "/api/v2/manager-reads/resume", "{\"all\":true}")), seen);
        } finally {
            server.stop(0);
        }
    }

    @Test
    void withoutYesOrWithAMalformedCommandNothingIsSent(@TempDir Path home) throws Exception {
        List<Seen> seen = new ArrayList<>();
        HttpServer server = serve(seen);
        try {
            NexusSessionCli cli = loggedIn(home, server);
            String[][] unsent = {
                    {"manager-reads-pause", "all", "Policy clone at night"},
                    {"manager-reads-resume", "dev-1"},
                    {"manager-reads-pause", "dev-1", "--yes"},
                    {"manager-reads-pause", "dev-1", "  ", "--yes"},
                    {"manager-reads-resume", "dev-1", "--keep-running", "--yes"},
                    {"manager-reads-resume", "--yes"},
                    {"manager-reads", "dev-1"}};
            for (String[] command : unsent) {
                assertEquals(2, run(cli, command), String.join("|", command));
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
        for (String name : ManagerReadsCli.names()) {
            assertTrue(usage.contains("  " + name), "printUsage lists " + name);
            assertTrue(doc.contains("`" + name), "NEXUS_CLI.md has a row for " + name);
        }
    }
}
