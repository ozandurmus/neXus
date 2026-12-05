package com.securityexpert.nexus.ui2.cli;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import com.sun.net.httpserver.HttpServer;

/** {@code log-templates}, {@code log-template} and {@code log-fleet-findings}: GET reads of the fleet rare-events routes, malformed words refused before a request. */
class LogTemplateCliTest {
    @Test
    void templateCommandsCallTheTwoReadRoutesAndNothingElse(@TempDir Path home) throws Exception {
        List<String> calls = new CopyOnWriteArrayList<>();
        List<String> bodies = new CopyOnWriteArrayList<>();
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/", exchange -> {
            calls.add(exchange.getRequestMethod() + " " + exchange.getRequestURI());
            bodies.add(new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8));
            byte[] out = "{}".getBytes(StandardCharsets.UTF_8);
            exchange.sendResponseHeaders(200, out.length);
            exchange.getResponseBody().write(out);
            exchange.close();
        });
        server.start();
        try {
            NexusSessionCli cli = new NexusSessionCli(home);
            cli.saveSession(new NexusSessionCli.Session("http://127.0.0.1:" + server.getAddress().getPort(), "opaque-cookie", "csrf-9"));
            String id = "t0123456789abcdef0123456789abcde";
            assertEquals(0, cli.run(new String[] {"log-templates"}));
            assertEquals(0, cli.run(new String[] {"log-templates", "--rare", "days=14", "source=cp_messages", "limit=20"}));
            assertEquals(0, cli.run(new String[] {"log-template", id}));
            assertEquals(0, cli.run(new String[] {"log-template", id, "days=3"}));
            assertEquals(List.of("GET /api/v2/log-templates?rare=true",
                    "GET /api/v2/log-templates?rare=true&days=14&source=cp_messages&limit=20",
                    "GET /api/v2/log-templates/" + id, "GET /api/v2/log-templates/" + id + "?days=3"), calls);
            assertTrue(bodies.stream().allMatch(String::isEmpty), "reads carry no body: " + bodies);
            calls.clear();
            assertEquals(2, cli.run(new String[] {"log-template"}));
            assertEquals(2, cli.run(new String[] {"log-template", "../x"}));
            assertEquals(2, cli.run(new String[] {"log-template", id, "days=29"}));
            assertEquals(2, cli.run(new String[] {"log-templates", "days=0"}));
            assertEquals(2, cli.run(new String[] {"log-templates", "limit=201"}));
            assertEquals(2, cli.run(new String[] {"log-templates", "source=../x"}));
            assertEquals(2, cli.run(new String[] {"log-templates", "device=dev-1"}));
            assertEquals(2, cli.run(new String[] {"log-templates", "days"}));
            assertTrue(calls.isEmpty(), calls.toString());
        } finally {
            server.stop(0);
        }
    }

    @Test
    void fleetFindingsCommandReadsTheFleetFindingsRouteAndPrintsTheAnswer(@TempDir Path home) throws Exception {
        List<String> calls = new CopyOnWriteArrayList<>();
        List<String> bodies = new CopyOnWriteArrayList<>();
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/", exchange -> {
            calls.add(exchange.getRequestMethod() + " " + exchange.getRequestURI());
            bodies.add(new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8));
            byte[] out = "{\"findings\":[{\"template\":\"fleet-marker-1\"}]}".getBytes(StandardCharsets.UTF_8);
            exchange.sendResponseHeaders(200, out.length);
            exchange.getResponseBody().write(out);
            exchange.close();
        });
        server.start();
        PrintStream original = System.out;
        ByteArrayOutputStream captured = new ByteArrayOutputStream();
        try {
            NexusSessionCli cli = new NexusSessionCli(home);
            cli.saveSession(new NexusSessionCli.Session("http://127.0.0.1:" + server.getAddress().getPort(), "opaque-cookie", "csrf-9"));
            System.setOut(new PrintStream(captured, true, StandardCharsets.UTF_8));
            assertEquals(0, cli.run(new String[] {"log-fleet-findings"}));
            assertEquals(0, cli.run(new String[] {"log-fleet-findings", "source=cp_messages", "limit=20"}));
            assertEquals(0, cli.run(new String[] {"log-fleet-findings", "limit=200"}));
            System.setOut(original);
            assertEquals(List.of("GET /api/v2/log-templates/fleet-findings",
                    "GET /api/v2/log-templates/fleet-findings?source=cp_messages&limit=20",
                    "GET /api/v2/log-templates/fleet-findings?limit=200"), calls);
            assertTrue(bodies.stream().allMatch(String::isEmpty), "reads carry no body: " + bodies);
            assertTrue(captured.toString(StandardCharsets.UTF_8).contains("fleet-marker-1"), captured.toString(StandardCharsets.UTF_8));
            calls.clear();
            assertEquals(2, cli.run(new String[] {"log-fleet-findings", "limit=0"}));
            assertEquals(2, cli.run(new String[] {"log-fleet-findings", "limit=201"}));
            assertEquals(2, cli.run(new String[] {"log-fleet-findings", "limit=x"}));
            assertEquals(2, cli.run(new String[] {"log-fleet-findings", "source=../x"}));
            assertEquals(2, cli.run(new String[] {"log-fleet-findings", "source=CP"}));
            assertEquals(2, cli.run(new String[] {"log-fleet-findings", "days=7"}));
            assertEquals(2, cli.run(new String[] {"log-fleet-findings", "device=dev-1"}));
            assertEquals(2, cli.run(new String[] {"log-fleet-findings", "stray"}));
            assertEquals(2, cli.run(new String[] {"log-fleet-findings", "--rare"}));
            assertTrue(calls.isEmpty(), calls.toString());
        } finally {
            System.setOut(original);
            server.stop(0);
        }
    }

    @Test
    void templateCommandPrintsTheExamplePointersAndTheViewCommandButNeverALine(@TempDir Path home) throws Exception {
        List<String> calls = new CopyOnWriteArrayList<>();
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        String answer = "{\"state\":\"OK\",\"template\":{\"examples\":["
                + "{\"device\":\"FW-TANGO-04\",\"source\":\"cp_messages\",\"day\":\"2026-11-18\",\"chunk_id\":\"chunk-a\",\"offset\":100,\"length\":80},"
                + "{\"device\":\"FW-JULIET-06\",\"source\":\"cp_messages\",\"day\":\"2026-11-17\",\"chunk_id\":\"chunk-b\",\"offset\":2048,\"length\":3000},"
                + "{\"device\":\"FW-BRAVO-02\",\"source\":\"cp_messages\",\"day\":\"2026-11-16\",\"chunk_id\":\"x; rm\",\"offset\":1,\"length\":2}],"
                + "\"examples_state\":\"OK\"}}";
        server.createContext("/", exchange -> {
            calls.add(exchange.getRequestMethod() + " " + exchange.getRequestURI());
            byte[] out = answer.getBytes(StandardCharsets.UTF_8);
            exchange.sendResponseHeaders(200, out.length);
            exchange.getResponseBody().write(out);
            exchange.close();
        });
        server.start();
        PrintStream original = System.out;
        ByteArrayOutputStream captured = new ByteArrayOutputStream();
        try {
            NexusSessionCli cli = new NexusSessionCli(home);
            cli.saveSession(new NexusSessionCli.Session("http://127.0.0.1:" + server.getAddress().getPort(), "opaque-cookie", "csrf-9"));
            System.setOut(new PrintStream(captured, true, StandardCharsets.UTF_8));
            assertEquals(0, cli.run(new String[] {"log-template", "t0123456789abcdef0123456789abcde"}));
            System.setOut(original);
            String text = captured.toString(StandardCharsets.UTF_8);
            assertEquals(List.of("GET /api/v2/log-templates/t0123456789abcdef0123456789abcde"), calls, "one read, no log read");
            assertTrue(text.contains("examples (OK): 2 pointers"), text);
            assertTrue(text.contains("1. FW-TANGO-04 2026-11-18 cp_messages chunk=chunk-a offset=100 length=80"), text);
            assertTrue(text.contains("syslog-view chunk-a offset=100 limit=1024"), text);
            assertTrue(text.contains("syslog-view chunk-b offset=2048 limit=3072"), text);
            assertTrue(!text.contains("syslog-view x; rm"), "a chunk id outside the closed character set is not turned into a command: " + text);
        } finally {
            System.setOut(original);
            server.stop(0);
        }
    }
}
