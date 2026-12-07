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

/** CLI parity of the event retention setting: each command is the same call the route takes, with the same body; a malformed command is refused before any call. */
class EventTriggerRetentionCliTest {

    @Test
    void theCommandsCallTheRetentionRouteWithThePinnedBodiesAndPrintTheWarning(@TempDir Path home) throws Exception {
        List<String> calls = new CopyOnWriteArrayList<>();
        List<String> bodies = new CopyOnWriteArrayList<>();
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/", exchange -> {
            calls.add(exchange.getRequestMethod() + " " + exchange.getRequestURI());
            bodies.add(new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8));
            byte[] out = "{\"event_retention\":{\"days\":30},\"changed\":true,\"warning\":\"older rows are deleted at the next pass\"}"
                    .getBytes(StandardCharsets.UTF_8);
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
            assertEquals(0, cli.run(new String[] {"event-trigger-event-retention"}));
            assertEquals(0, cli.run(new String[] {"event-trigger-event-retention-set", "days=30", "reason=quarterly", "review", "done"}));
            assertEquals(0, cli.run(new String[] {"event-trigger-event-retention-set", "days=default", "reason=back", "to", "default"}));
            assertEquals(List.of(
                    "GET /api/v2/event-trigger/event-retention",
                    "PUT /api/v2/event-trigger/event-retention",
                    "PUT /api/v2/event-trigger/event-retention"), calls);
            assertEquals("{\"days\":30,\"reason\":\"quarterly review done\"}", bodies.get(1));
            assertEquals("{\"days\":90,\"reason\":\"back to default\"}", bodies.get(2));
            assertTrue(captured.toString(StandardCharsets.UTF_8).contains("older rows are deleted at the next pass"),
                    "the server's warning is printed");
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
            // no days, no reason, an empty reason, a non-number, a negative number, a wrong key, an unknown trailing word
            assertEquals(2, cli.run(new String[] {"event-trigger-event-retention-set"}));
            assertEquals(2, cli.run(new String[] {"event-trigger-event-retention-set", "days=30"}));
            assertEquals(2, cli.run(new String[] {"event-trigger-event-retention-set", "reason=quarterly review"}));
            assertEquals(2, cli.run(new String[] {"event-trigger-event-retention-set", "days=30", "reason="}));
            assertEquals(2, cli.run(new String[] {"event-trigger-event-retention-set", "days=thirty", "reason=quarterly review"}));
            assertEquals(2, cli.run(new String[] {"event-trigger-event-retention-set", "days=-3", "reason=quarterly review"}));
            assertEquals(2, cli.run(new String[] {"event-trigger-event-retention-set", "days=30.5", "reason=quarterly review"}));
            assertEquals(2, cli.run(new String[] {"event-trigger-event-retention-set", "days=30", "colour=red", "reason=quarterly review"}));
            assertEquals(2, cli.run(new String[] {"event-trigger-event-retention", "extra"}));
            assertTrue(calls.isEmpty(), calls.toString());
        } finally {
            server.stop(0);
        }
    }
}
