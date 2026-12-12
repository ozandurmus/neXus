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

/** CLI parity of the event trigger settings (silent-source notice days, relay heartbeat window, reconnect grace, DEGRADED lookback): each command is the same call the route takes, with the same body; a malformed command is refused before any call. */
class EventTriggerSilenceCliTest {

    @Test
    void theCommandsCallTheRetentionRouteWithThePinnedBodiesAndPrintTheWarning(@TempDir Path home) throws Exception {
        List<String> calls = new CopyOnWriteArrayList<>();
        List<String> bodies = new CopyOnWriteArrayList<>();
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/", exchange -> {
            calls.add(exchange.getRequestMethod() + " " + exchange.getRequestURI());
            bodies.add(new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8));
            byte[] out = "{\"silence_setting\":{\"silence_days\":30},\"changed\":true,\"warning\":\"a longer value hides a silent source for longer\"}"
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
            assertEquals(0, cli.run(new String[] {"event-trigger-silence-days"}));
            assertEquals(0, cli.run(new String[] {"event-trigger-silence-days-set", "days=30", "reason=quarterly", "review", "done"}));
            assertEquals(0, cli.run(new String[] {"event-trigger-silence-days-set", "days=default", "reason=back", "to", "default"}));
            assertEquals(List.of(
                    "GET /api/v2/event-trigger/silence-days",
                    "PUT /api/v2/event-trigger/silence-days",
                    "PUT /api/v2/event-trigger/silence-days"), calls);
            assertEquals("{\"silence_days\":30,\"reason\":\"quarterly review done\"}", bodies.get(1));
            assertEquals("{\"silence_days\":14,\"reason\":\"back to default\"}", bodies.get(2));
            assertTrue(captured.toString(StandardCharsets.UTF_8).contains("a longer value hides a silent source for longer"),
                    "the server's warning is printed");
        } finally {
            System.setOut(original);
            server.stop(0);
        }
    }

    @Test
    void theLivenessWindowFlagsSendTheirWireKeysInOrderAndDefaultSendsTheShippedNumbers(@TempDir Path home) throws Exception {
        List<String> calls = new CopyOnWriteArrayList<>();
        List<String> bodies = new CopyOnWriteArrayList<>();
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/", exchange -> {
            calls.add(exchange.getRequestMethod() + " " + exchange.getRequestURI());
            bodies.add(new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8));
            byte[] out = "{\"silence_setting\":{\"heartbeat_window_minutes\":30},\"changed\":true}".getBytes(StandardCharsets.UTF_8);
            exchange.sendResponseHeaders(200, out.length);
            exchange.getResponseBody().write(out);
            exchange.close();
        });
        server.start();
        PrintStream original = System.out;
        try {
            System.setOut(new PrintStream(new ByteArrayOutputStream(), true, StandardCharsets.UTF_8));
            NexusSessionCli cli = new NexusSessionCli(home);
            cli.saveSession(new NexusSessionCli.Session("http://127.0.0.1:" + server.getAddress().getPort(), "opaque-cookie", "csrf-9"));
            assertEquals(0, cli.run(new String[] {"event-trigger-silence-days-set", "heartbeat=30", "reason=slow", "exporter", "interval"}));
            assertEquals(0, cli.run(new String[] {"event-trigger-silence-days-set", "grace=2", "reason=flapping", "link"}));
            // the order of the flags does not matter; the body keeps the wire order of the three numbers
            assertEquals(0, cli.run(new String[] {"event-trigger-silence-days-set", "grace=10", "days=20", "heartbeat=45", "reason=review", "done"}));
            assertEquals(0, cli.run(new String[] {"event-trigger-silence-days-set", "heartbeat=default", "grace=default", "reason=back", "to", "default"}));
            assertEquals(List.of("PUT /api/v2/event-trigger/silence-days", "PUT /api/v2/event-trigger/silence-days",
                    "PUT /api/v2/event-trigger/silence-days", "PUT /api/v2/event-trigger/silence-days"), calls);
            assertEquals("{\"heartbeat_window_minutes\":30,\"reason\":\"slow exporter interval\"}", bodies.get(0));
            assertEquals("{\"reconnect_grace_minutes\":2,\"reason\":\"flapping link\"}", bodies.get(1));
            assertEquals("{\"silence_days\":20,\"heartbeat_window_minutes\":45,\"reconnect_grace_minutes\":10,\"reason\":\"review done\"}", bodies.get(2));
            assertEquals("{\"heartbeat_window_minutes\":15,\"reconnect_grace_minutes\":5,\"reason\":\"back to default\"}", bodies.get(3));
        } finally {
            System.setOut(original);
            server.stop(0);
        }
    }

    @Test
    void aMalformedWindowCommandIsRefusedBeforeAnyCall(@TempDir Path home) throws Exception {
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
            assertEquals(2, cli.run(new String[] {"event-trigger-silence-days-set", "heartbeat=15"}));
            assertEquals(2, cli.run(new String[] {"event-trigger-silence-days-set", "heartbeat=soon", "reason=slow exporter"}));
            assertEquals(2, cli.run(new String[] {"event-trigger-silence-days-set", "grace=-1", "reason=flapping link"}));
            assertEquals(2, cli.run(new String[] {"event-trigger-silence-days-set", "grace=2.5", "reason=flapping link"}));
            assertEquals(2, cli.run(new String[] {"event-trigger-silence-days-set", "heartbeat=15", "heartbeat=20", "reason=twice"}));
            assertEquals(2, cli.run(new String[] {"event-trigger-silence-days-set", "window=15", "reason=unknown key"}));
            assertEquals(2, cli.run(new String[] {"event-trigger-silence-days-set", "lookback=soon", "reason=a week"}));
            assertEquals(2, cli.run(new String[] {"event-trigger-silence-days-set", "lookback=-1", "reason=a week"}));
            assertEquals(2, cli.run(new String[] {"event-trigger-silence-days-set", "lookback=3.5", "reason=a week"}));
            assertEquals(2, cli.run(new String[] {"event-trigger-silence-days-set", "lookback=3", "lookback=4", "reason=twice"}));
            assertEquals(2, cli.run(new String[] {"event-trigger-silence-days-set", "lookback=3"}));
            assertEquals(2, cli.run(new String[] {"event-trigger-silence-days-set", "reason=only a reason"}));
            assertTrue(calls.isEmpty(), calls.toString());
        } finally {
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
            assertEquals(2, cli.run(new String[] {"event-trigger-silence-days-set"}));
            assertEquals(2, cli.run(new String[] {"event-trigger-silence-days-set", "days=30"}));
            assertEquals(2, cli.run(new String[] {"event-trigger-silence-days-set", "reason=quarterly review"}));
            assertEquals(2, cli.run(new String[] {"event-trigger-silence-days-set", "days=30", "reason="}));
            assertEquals(2, cli.run(new String[] {"event-trigger-silence-days-set", "days=thirty", "reason=quarterly review"}));
            assertEquals(2, cli.run(new String[] {"event-trigger-silence-days-set", "days=-3", "reason=quarterly review"}));
            assertEquals(2, cli.run(new String[] {"event-trigger-silence-days-set", "days=30.5", "reason=quarterly review"}));
            assertEquals(2, cli.run(new String[] {"event-trigger-silence-days-set", "days=30", "colour=red", "reason=quarterly review"}));
            assertEquals(2, cli.run(new String[] {"event-trigger-silence-days", "extra"}));
            assertTrue(calls.isEmpty(), calls.toString());
        } finally {
            server.stop(0);
        }
    }

    @Test
    void theLookbackFlagSendsItsWireKeyInOrderAndDefaultSendsSevenDays(@TempDir Path home) throws Exception {
        List<String> calls = new CopyOnWriteArrayList<>();
        List<String> bodies = new CopyOnWriteArrayList<>();
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/", exchange -> {
            calls.add(exchange.getRequestMethod() + " " + exchange.getRequestURI());
            bodies.add(new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8));
            byte[] out = "{\"silence_setting\":{\"degraded_lookback_days\":3},\"changed\":true}".getBytes(StandardCharsets.UTF_8);
            exchange.sendResponseHeaders(200, out.length);
            exchange.getResponseBody().write(out);
            exchange.close();
        });
        server.start();
        PrintStream original = System.out;
        try {
            System.setOut(new PrintStream(new ByteArrayOutputStream(), true, StandardCharsets.UTF_8));
            NexusSessionCli cli = new NexusSessionCli(home);
            cli.saveSession(new NexusSessionCli.Session("http://127.0.0.1:" + server.getAddress().getPort(), "opaque-cookie", "csrf-9"));
            assertEquals(0, cli.run(new String[] {"event-trigger-silence-days-set", "lookback=3", "reason=quiet", "source", "reads", "healthy", "sooner"}));
            assertEquals(0, cli.run(new String[] {"event-trigger-silence-days-set", "lookback=default", "reason=back", "to", "default"}));
            assertEquals(0, cli.run(new String[] {"event-trigger-silence-days-set", "lookback=14", "grace=10", "days=20", "heartbeat=45", "reason=all", "four"}));
            assertEquals(List.of("PUT /api/v2/event-trigger/silence-days", "PUT /api/v2/event-trigger/silence-days",
                    "PUT /api/v2/event-trigger/silence-days"), calls);
            assertEquals("{\"degraded_lookback_days\":3,\"reason\":\"quiet source reads healthy sooner\"}", bodies.get(0));
            assertEquals("{\"degraded_lookback_days\":7,\"reason\":\"back to default\"}", bodies.get(1));
            assertEquals("{\"silence_days\":20,\"heartbeat_window_minutes\":45,\"reconnect_grace_minutes\":10,\"degraded_lookback_days\":14,\"reason\":\"all four\"}", bodies.get(2));
        } finally {
            System.setOut(original);
            server.stop(0);
        }
    }
}
