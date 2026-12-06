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

/** CLI parity of the pilot measurement read: the same GET the screen makes, printed as the server answers; a bad command is refused before any call. */
class EventTriggerPilotCliTest {

    @Test
    void theCommandCallsThePilotRouteAndPrintsTheAnswer(@TempDir Path home) throws Exception {
        List<String> calls = new CopyOnWriteArrayList<>();
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/", exchange -> {
            calls.add(exchange.getRequestMethod() + " " + exchange.getRequestURI());
            byte[] out = "{\"window_days\":3,\"days\":[]}".getBytes(StandardCharsets.UTF_8);
            exchange.sendResponseHeaders(200, out.length);
            exchange.getResponseBody().write(out);
            exchange.close();
        });
        server.start();
        PrintStream original = System.out;
        ByteArrayOutputStream captured = new ByteArrayOutputStream();
        try {
            System.setOut(new PrintStream(captured, true, StandardCharsets.UTF_8));
            NexusSessionCli cli = new NexusSessionCli(home);
            cli.saveSession(new NexusSessionCli.Session("http://127.0.0.1:" + server.getAddress().getPort(), "opaque-cookie", "csrf-9"));
            assertEquals(0, cli.run(new String[] {"event-trigger-pilot"}));
            assertEquals(0, cli.run(new String[] {"event-trigger-pilot", "days=3"}));
            assertEquals(List.of(
                    "GET /api/v2/event-trigger/pilot-measurement",
                    "GET /api/v2/event-trigger/pilot-measurement?days=3"), calls);
            assertTrue(captured.toString(StandardCharsets.UTF_8).contains("\"window_days\":3"));
        } finally {
            System.setOut(original);
            server.stop(0);
        }
    }

    @Test
    void aMalformedCommandIsRefusedBeforeAnyCall(@TempDir Path home) throws Exception {
        List<String> calls = new CopyOnWriteArrayList<>();
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/", exchange -> {
            calls.add(exchange.getRequestMethod() + " " + exchange.getRequestURI());
            exchange.sendResponseHeaders(200, -1);
            exchange.close();
        });
        server.start();
        try {
            NexusSessionCli cli = new NexusSessionCli(home);
            cli.saveSession(new NexusSessionCli.Session("http://127.0.0.1:" + server.getAddress().getPort(), "opaque-cookie", "csrf-9"));
            assertEquals(2, cli.run(new String[] {"event-trigger-pilot", "days=x"}));
            assertEquals(2, cli.run(new String[] {"event-trigger-pilot", "14"}));
            assertEquals(2, cli.run(new String[] {"event-trigger-pilot", "days=7", "days=8"}));
            assertEquals(2, cli.run(new String[] {"event-trigger-pilot", "days=-1"}));
            assertTrue(calls.isEmpty(), calls.toString());
        } finally {
            server.stop(0);
        }
    }

    @Test
    void theRetentionCommandsCallTheCounterRetentionRouteWithThePinnedBodies(@TempDir Path home) throws Exception {
        List<String> calls = new CopyOnWriteArrayList<>();
        List<String> bodies = new CopyOnWriteArrayList<>();
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/", exchange -> {
            calls.add(exchange.getRequestMethod() + " " + exchange.getRequestURI());
            bodies.add(new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8));
            byte[] out = "{\"counter_retention\":{\"days\":30}}".getBytes(StandardCharsets.UTF_8);
            exchange.sendResponseHeaders(200, out.length);
            exchange.getResponseBody().write(out);
            exchange.close();
        });
        server.start();
        PrintStream original = System.out;
        ByteArrayOutputStream captured = new ByteArrayOutputStream();
        try {
            System.setOut(new PrintStream(captured, true, StandardCharsets.UTF_8));
            NexusSessionCli cli = new NexusSessionCli(home);
            cli.saveSession(new NexusSessionCli.Session("http://127.0.0.1:" + server.getAddress().getPort(), "opaque-cookie", "csrf-9"));
            assertEquals(0, cli.run(new String[] {"event-trigger-counter-retention"}));
            assertEquals(0, cli.run(new String[] {"event-trigger-counter-retention-set", "days=30", "reason=pilot", "record", "kept", "short"}));
            assertEquals(0, cli.run(new String[] {"event-trigger-counter-retention-set", "days=default", "reason=back to the default"}));
            assertEquals(List.of(
                    "GET /api/v2/event-trigger/counter-retention",
                    "PUT /api/v2/event-trigger/counter-retention",
                    "PUT /api/v2/event-trigger/counter-retention"), calls);
            assertEquals("{\"days\":30,\"reason\":\"pilot record kept short\"}", bodies.get(1));
            assertEquals("{\"days\":90,\"reason\":\"back to the default\"}", bodies.get(2));
            assertTrue(captured.toString(StandardCharsets.UTF_8).contains("\"counter_retention\""));
        } finally {
            System.setOut(original);
            server.stop(0);
        }
    }

    @Test
    void aMalformedRetentionCommandIsRefusedBeforeAnyCall(@TempDir Path home) throws Exception {
        List<String> calls = new CopyOnWriteArrayList<>();
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/", exchange -> {
            calls.add(exchange.getRequestMethod() + " " + exchange.getRequestURI());
            exchange.sendResponseHeaders(200, -1);
            exchange.close();
        });
        server.start();
        try {
            NexusSessionCli cli = new NexusSessionCli(home);
            cli.saveSession(new NexusSessionCli.Session("http://127.0.0.1:" + server.getAddress().getPort(), "opaque-cookie", "csrf-9"));
            assertEquals(2, cli.run(new String[] {"event-trigger-counter-retention", "days=30"}));
            assertEquals(2, cli.run(new String[] {"event-trigger-counter-retention-set"}));
            assertEquals(2, cli.run(new String[] {"event-trigger-counter-retention-set", "days=30"}));
            assertEquals(2, cli.run(new String[] {"event-trigger-counter-retention-set", "30", "reason=pilot record kept"}));
            assertEquals(2, cli.run(new String[] {"event-trigger-counter-retention-set", "days=x", "reason=pilot record kept"}));
            assertEquals(2, cli.run(new String[] {"event-trigger-counter-retention-set", "days=-3", "reason=pilot record kept"}));
            assertEquals(2, cli.run(new String[] {"event-trigger-counter-retention-set", "days=30.5", "reason=pilot record kept"}));
            assertEquals(2, cli.run(new String[] {"event-trigger-counter-retention-set", "days=30", "reason="}));
            assertEquals(2, cli.run(new String[] {"event-trigger-counter-retention-set", "days=30", "note=pilot record kept"}));
            assertTrue(calls.isEmpty(), calls.toString());
        } finally {
            server.stop(0);
        }
    }
}
