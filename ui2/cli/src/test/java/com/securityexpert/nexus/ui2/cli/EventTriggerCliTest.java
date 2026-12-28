package com.securityexpert.nexus.ui2.cli;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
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

/**
 * CLI parity of the event trigger's direct syslog receiver: each command is the same call the screen makes, with the same body;
 * the CLI shapes the request and prints the server's answer, and a malformed command is refused before any call. The sender
 * address of a source is only ever sent, never printed back.
 */
class EventTriggerCliTest {

    private static final String ADDRESS = "192.0.2.10";

    @Test
    void theCommandsCallTheEventTriggerRoutesWithThePinnedBodies(@TempDir Path home) throws Exception {
        List<String> calls = new CopyOnWriteArrayList<>();
        List<String> bodies = new CopyOnWriteArrayList<>();
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/", exchange -> {
            calls.add(exchange.getRequestMethod() + " " + exchange.getRequestURI());
            bodies.add(new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8));
            byte[] out = "{\"source\":{\"sourceRef\":\"cp-src-1\"}}".getBytes(StandardCharsets.UTF_8);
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
            assertEquals(0, cli.run(new String[] {"event-trigger-status"}));
            assertEquals(0, cli.run(new String[] {"event-trigger-receiver", "transport=UDP", "port=5514", "reason=pilot", "gateway", "intake"}));
            assertEquals(0, cli.run(new String[] {"event-trigger-receiver", "transport=NONE", "reason=pilot paused for now"}));
            assertEquals(0, cli.run(new String[] {"event-trigger-source-add", "cp-src-1", ADDRESS, "domain=Domain-TANGO", "reason=pilot", "gateway"}));
            assertEquals(0, cli.run(new String[] {"event-trigger-source-add", "cp-src-2", "198.51.100.7", "reason=second pilot gateway"}));
            assertEquals(0, cli.run(new String[] {"event-trigger-source-remove", "cp-src-1", "reason=gateway", "retired"}));
            assertEquals(0, cli.run(new String[] {"event-trigger-kill-switch", "GLOBAL", "GLOBAL", "on", "reason=pilot", "starts"}));
            assertEquals(0, cli.run(new String[] {"event-trigger-kill-switch", "EVENT_SOURCE", "cp-src-1", "off", "reason=source", "paused"}));

            assertEquals(List.of(
                    "GET /api/v2/event-trigger/status",
                    "PUT /api/v2/event-trigger/receiver",
                    "PUT /api/v2/event-trigger/receiver",
                    "POST /api/v2/event-trigger/sources",
                    "POST /api/v2/event-trigger/sources",
                    "POST /api/v2/event-trigger/sources/cp-src-1/remove",
                    "PUT /api/v2/event-trigger/kill-switch",
                    "PUT /api/v2/event-trigger/kill-switch"), calls);
            assertEquals("{\"transport\":\"UDP\",\"port\":5514,\"reason\":\"pilot gateway intake\"}", bodies.get(1));
            assertEquals("{\"transport\":\"NONE\",\"port\":null,\"reason\":\"pilot paused for now\"}", bodies.get(2));
            assertEquals("{\"sourceId\":\"cp-src-1\",\"sourceAddress\":\"" + ADDRESS + "\",\"domainLabel\":\"Domain-TANGO\",\"reason\":\"pilot gateway\"}", bodies.get(3));
            assertEquals("{\"sourceId\":\"cp-src-2\",\"sourceAddress\":\"198.51.100.7\",\"domainLabel\":null,\"reason\":\"second pilot gateway\"}", bodies.get(4));
            assertEquals("{\"reason\":\"gateway retired\"}", bodies.get(5));
            assertEquals("{\"level\":\"GLOBAL\",\"key\":\"GLOBAL\",\"enabled\":true,\"reason\":\"pilot starts\"}", bodies.get(6));
            assertEquals("{\"level\":\"EVENT_SOURCE\",\"key\":\"cp-src-1\",\"enabled\":false,\"reason\":\"source paused\"}", bodies.get(7));
            assertFalse(captured.toString(StandardCharsets.UTF_8).contains(ADDRESS), "the address is never printed back");

            assertEquals(0, cli.run(new String[] {"event-trigger-source-add", "pan-src-1", "192.0.2.30", "vendor=PALO_ALTO", "reason=pilot", "firewall"}));
            assertEquals("{\"sourceId\":\"pan-src-1\",\"sourceAddress\":\"192.0.2.30\",\"vendor\":\"PALO_ALTO\",\"domainLabel\":null,\"reason\":\"pilot firewall\"}", bodies.get(8));

            assertEquals(0, cli.run(new String[] {"event-trigger-source-add", "cp-src-3", "192.0.2.31", "manager=mds-1", "manager-domain=dom-1", "reason=bound", "source"}));
            assertEquals("{\"sourceId\":\"cp-src-3\",\"sourceAddress\":\"192.0.2.31\",\"domainLabel\":null,\"managerId\":\"mds-1\",\"managerDomainRef\":\"dom-1\",\"reason\":\"bound source\"}", bodies.get(9));
            assertEquals(0, cli.run(new String[] {"event-trigger-source-bind", "cp-src-3", "manager=mds-1", "reason=whole", "manager"}));
            assertEquals("POST /api/v2/event-trigger/sources/cp-src-3/binding", calls.get(10));
            assertEquals("{\"managerId\":\"mds-1\",\"managerDomainRef\":null,\"reason\":\"whole manager\"}", bodies.get(10));
            assertEquals(0, cli.run(new String[] {"event-trigger-source-bind", "cp-src-3", "manager=none", "reason=unbound"}));
            assertEquals("{\"managerId\":null,\"managerDomainRef\":null,\"reason\":\"unbound\"}", bodies.get(11));
        } finally {
            System.setOut(original);
            server.stop(0);
        }
    }

    @Test
    void theStatusVerbPrintsTheDecisionOutcomeCountsAsTheServerSendsThem(@TempDir Path home) throws Exception {
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/", exchange -> {
            byte[] out = ("{\"decisionOutcomes\":{\"last24h\":{\"SUBMIT\":3,\"DEFERRED_BACKUP_WINDOW\":2,"
                    + "\"DEFERRED_WINDOW_GUARD\":0,\"DEFERRED_SOURCE_BUSY\":1,\"DEBOUNCED\":5}}}").getBytes(StandardCharsets.UTF_8);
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
            assertEquals(0, cli.run(new String[] {"event-trigger-status"}));
        } finally {
            System.setOut(original);
            server.stop(0);
        }
        String printed = captured.toString(StandardCharsets.UTF_8);
        assertTrue(printed.contains("decisionOutcomes"), printed);
        assertTrue(printed.contains("DEFERRED_BACKUP_WINDOW"), printed);
        assertTrue(printed.contains("DEBOUNCED"), printed);
    }

    @Test
    void theStatusVerbPrintsEachSourcesOutcomeWindowAsTheServerSendsIt(@TempDir Path home) throws Exception {
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/", exchange -> {
            byte[] out = ("{\"sources\":[{\"sourceRef\":\"cp-src-1\",\"outcomeWindow\":{\"days\":7,\"measured\":true,"
                    + "\"newestHourCounted\":\"2026-12-12T10:00:00Z\",\"counts\":{\"ACCEPTED\":0,\"NOT_ALLOWLISTED\":9}}},"
                    + "{\"sourceRef\":\"cp-src-2\",\"outcomeWindow\":null}]}").getBytes(StandardCharsets.UTF_8);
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
            assertEquals(0, cli.run(new String[] {"event-trigger-status"}));
        } finally {
            System.setOut(original);
            server.stop(0);
        }
        String printed = captured.toString(StandardCharsets.UTF_8);
        assertTrue(printed.contains("\"outcomeWindow\":{\"days\":7"), printed);
        assertTrue(printed.contains("\"NOT_ALLOWLISTED\":9"), printed);
        assertTrue(printed.contains("\"outcomeWindow\":null"), "not measured stays null, never zeros: " + printed);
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
            // no reason, an empty reason, no transport, a bad port, an unknown key, a repeated key
            assertEquals(2, cli.run(new String[] {"event-trigger-receiver", "transport=UDP", "port=5514"}));
            assertEquals(2, cli.run(new String[] {"event-trigger-receiver", "transport=UDP", "port=5514", "reason="}));
            assertEquals(2, cli.run(new String[] {"event-trigger-receiver", "port=5514", "reason=pilot gateway"}));
            assertEquals(2, cli.run(new String[] {"event-trigger-receiver", "transport=UDP", "port=http", "reason=pilot gateway"}));
            assertEquals(2, cli.run(new String[] {"event-trigger-receiver", "transport=UDP", "colour=red", "reason=pilot gateway"}));
            assertEquals(2, cli.run(new String[] {"event-trigger-receiver", "transport=UDP", "transport=TCP", "reason=pilot gateway"}));
            // source commands: a missing address, a bad id, a bad option, no reason
            assertEquals(2, cli.run(new String[] {"event-trigger-source-add", "cp-src-1"}));
            assertEquals(2, cli.run(new String[] {"event-trigger-source-add", "cp/src", ADDRESS, "reason=pilot gateway"}));
            assertEquals(2, cli.run(new String[] {"event-trigger-source-add", "cp-src-1", ADDRESS, "colour=red", "reason=pilot gateway"}));
            assertEquals(2, cli.run(new String[] {"event-trigger-source-add", "cp-src-1", ADDRESS, "domain=Domain-TANGO"}));
            assertEquals(2, cli.run(new String[] {"event-trigger-source-remove", "cp-src-1"}));
            assertEquals(2, cli.run(new String[] {"event-trigger-source-remove", "../x", "reason=gateway retired"}));
            // kill switch: a bad level, a bad state, a bad key, no reason
            assertEquals(2, cli.run(new String[] {"event-trigger-kill-switch", "TENANT", "GLOBAL", "on", "reason=pilot starts"}));
            assertEquals(2, cli.run(new String[] {"event-trigger-kill-switch", "GLOBAL", "GLOBAL", "yes", "reason=pilot starts"}));
            assertEquals(2, cli.run(new String[] {"event-trigger-kill-switch", "GLOBAL", "a b", "on", "reason=pilot starts"}));
            assertEquals(2, cli.run(new String[] {"event-trigger-kill-switch", "GLOBAL", "GLOBAL", "on"}));
            assertEquals(2, cli.run(new String[] {"event-trigger-status", "extra"}));
            assertTrue(calls.isEmpty(), calls.toString());
        } finally {
            server.stop(0);
        }
    }

    @Test
    void theLimitsCommandsCallTheRateCapRoutesWithThePinnedBodies(@TempDir Path home) throws Exception {
        List<String> calls = new CopyOnWriteArrayList<>();
        List<String> bodies = new CopyOnWriteArrayList<>();
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/", exchange -> {
            calls.add(exchange.getRequestMethod() + " " + exchange.getRequestURI());
            bodies.add(new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8));
            byte[] out = ("{\"limits\":{\"source\":\"STORED\",\"per_source_rate_per_sec\":5,\"ceilings\":{\"per_source_rate_per_sec\":50,"
                    + "\"per_source_burst\":500,\"global_rate_per_sec\":2000,\"global_burst\":2000}}}").getBytes(StandardCharsets.UTF_8);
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
            assertEquals(0, cli.run(new String[] {"event-trigger-limits"}));
            assertEquals(0, cli.run(new String[] {"event-trigger-limits-set", "per_source_rate_per_sec=5", "per_source_burst=10",
                    "reason=tighten", "during", "the", "pilot"}));
            assertEquals(0, cli.run(new String[] {"event-trigger-limits-set", "global_burst=300", "reason=global", "cap", "lowered"}));
            assertEquals(0, cli.run(new String[] {"event-trigger-limits-set", "default", "reason=back", "to", "shipped", "values"}));

            assertEquals(List.of(
                    "GET /api/v2/event-trigger/receiver-limits",
                    "PUT /api/v2/event-trigger/receiver-limits",
                    "PUT /api/v2/event-trigger/receiver-limits",
                    "GET /api/v2/event-trigger/receiver-limits",
                    "PUT /api/v2/event-trigger/receiver-limits"), calls);
            assertEquals("{\"per_source_rate_per_sec\":5,\"per_source_burst\":10,\"reason\":\"tighten during the pilot\"}", bodies.get(1));
            assertEquals("{\"global_burst\":300,\"reason\":\"global cap lowered\"}", bodies.get(2));
            assertEquals("{\"per_source_rate_per_sec\":50,\"per_source_burst\":500,\"global_rate_per_sec\":2000,\"global_burst\":2000,"
                    + "\"reason\":\"back to shipped values\"}", bodies.get(4));
        } finally {
            System.setOut(original);
            server.stop(0);
        }
    }

    @Test
    void aMalformedLimitsCommandIsRefusedBeforeAnyCall(@TempDir Path home) throws Exception {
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
            // no value, no reason, an empty reason, a fraction, text, a negative, an unknown key, a repeated key, default with a value
            assertEquals(2, cli.run(new String[] {"event-trigger-limits-set", "reason=tighten the caps"}));
            assertEquals(2, cli.run(new String[] {"event-trigger-limits-set", "global_burst=300"}));
            assertEquals(2, cli.run(new String[] {"event-trigger-limits-set", "global_burst=300", "reason="}));
            assertEquals(2, cli.run(new String[] {"event-trigger-limits-set", "global_burst=3.5", "reason=tighten the caps"}));
            assertEquals(2, cli.run(new String[] {"event-trigger-limits-set", "global_burst=many", "reason=tighten the caps"}));
            assertEquals(2, cli.run(new String[] {"event-trigger-limits-set", "global_burst=-3", "reason=tighten the caps"}));
            assertEquals(2, cli.run(new String[] {"event-trigger-limits-set", "queue_slots=3", "reason=tighten the caps"}));
            assertEquals(2, cli.run(new String[] {"event-trigger-limits-set", "global_burst=3", "global_burst=4", "reason=tighten the caps"}));
            assertEquals(2, cli.run(new String[] {"event-trigger-limits-set", "default", "global_burst=3", "reason=tighten the caps"}));
            assertEquals(2, cli.run(new String[] {"event-trigger-limits-set", "default"}));
            assertEquals(2, cli.run(new String[] {"event-trigger-limits", "extra"}));
            assertTrue(calls.isEmpty(), calls.toString());
        } finally {
            server.stop(0);
        }
    }

    @Test
    void theTimingCommandsCallTheTimingRouteWithThePinnedBodies(@TempDir Path home) throws Exception {
        List<String> calls = new CopyOnWriteArrayList<>();
        List<String> bodies = new CopyOnWriteArrayList<>();
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/", exchange -> {
            calls.add(exchange.getRequestMethod() + " " + exchange.getRequestURI());
            bodies.add(new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8));
            byte[] out = "{\"timing\":{\"source\":\"SETTING\"}}".getBytes(StandardCharsets.UTF_8);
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
            assertEquals(0, cli.run(new String[] {"event-trigger-timing"}));
            assertEquals(0, cli.run(new String[] {"event-trigger-timing-set", "blackout_start_minute=60", "unit_hourly_cap=3",
                    "reason=tighten", "during", "the", "pilot"}));
            assertEquals(0, cli.run(new String[] {"event-trigger-timing-set", "fleet_hourly_cap=10", "quiet_debounce_seconds=120",
                    "max_debounce_wait_seconds=900", "unit_cooldown_seconds=1200", "blackout_end_minute=240", "guard_start_minute=30",
                    "reason=all", "the", "rest"}));
            assertEquals(0, cli.run(new String[] {"event-trigger-timing-set", "default", "reason=back", "to", "shipped", "values"}));

            assertEquals(List.of(
                    "GET /api/v2/event-trigger/timing",
                    "PUT /api/v2/event-trigger/timing",
                    "PUT /api/v2/event-trigger/timing",
                    "PUT /api/v2/event-trigger/timing"), calls);
            assertEquals("{\"blackout_start_minute\":60,\"unit_hourly_cap\":3,\"reason\":\"tighten during the pilot\"}", bodies.get(1));
            assertEquals("{\"blackout_end_minute\":240,\"guard_start_minute\":30,\"quiet_debounce_seconds\":120,"
                    + "\"max_debounce_wait_seconds\":900,\"unit_cooldown_seconds\":1200,\"fleet_hourly_cap\":10,"
                    + "\"reason\":\"all the rest\"}", bodies.get(2));
            assertEquals("{\"default\":true,\"reason\":\"back to shipped values\"}", bodies.get(3));
        } finally {
            System.setOut(original);
            server.stop(0);
        }
    }

    @Test
    void aMalformedTimingCommandIsRefusedBeforeAnyCall(@TempDir Path home) throws Exception {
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
            // no value, no reason, an empty reason, a fraction, text, a negative, an unknown key, a repeated key, default with a value
            assertEquals(2, cli.run(new String[] {"event-trigger-timing-set", "reason=tighten the timing"}));
            assertEquals(2, cli.run(new String[] {"event-trigger-timing-set", "unit_hourly_cap=3"}));
            assertEquals(2, cli.run(new String[] {"event-trigger-timing-set", "unit_hourly_cap=3", "reason="}));
            assertEquals(2, cli.run(new String[] {"event-trigger-timing-set", "unit_hourly_cap=3.5", "reason=tighten the timing"}));
            assertEquals(2, cli.run(new String[] {"event-trigger-timing-set", "unit_hourly_cap=few", "reason=tighten the timing"}));
            assertEquals(2, cli.run(new String[] {"event-trigger-timing-set", "unit_hourly_cap=-3", "reason=tighten the timing"}));
            assertEquals(2, cli.run(new String[] {"event-trigger-timing-set", "queue_slots=3", "reason=tighten the timing"}));
            assertEquals(2, cli.run(new String[] {"event-trigger-timing-set", "unit_hourly_cap=3", "unit_hourly_cap=4", "reason=tighten the timing"}));
            assertEquals(2, cli.run(new String[] {"event-trigger-timing-set", "default", "unit_hourly_cap=3", "reason=tighten the timing"}));
            assertEquals(2, cli.run(new String[] {"event-trigger-timing-set", "default"}));
            assertEquals(2, cli.run(new String[] {"event-trigger-timing", "extra"}));
            assertTrue(calls.isEmpty(), calls.toString());
        } finally {
            server.stop(0);
        }
    }
}
