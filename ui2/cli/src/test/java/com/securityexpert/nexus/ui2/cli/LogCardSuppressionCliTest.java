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

/**
 * CLI parity for suppressing a scenario card (LOG_DETECTION_ENGINE_DESIGN_2026_11_24.md section 7.3): a card id goes wherever a
 * marker id goes, on devices and on the cohort, as the same call the screen's API takes. The server owns the closed list of
 * suppressible cards; the CLI sends the id and prints the answer. Synthetic names only.
 */
class LogCardSuppressionCliTest {
    @Test
    void aCardIdIsSentAsTheRuleKeyOnDevicesAndOnTheCohortAndNeedsYes(@TempDir Path home) throws Exception {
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
            assertEquals(0, cli.run(new String[] {"log-suppress", "card.memory.dimm", "FW-TANGO-04,FW-JULIET-06", "30", "known", "noisy", "slot", "--yes"}));
            assertEquals(0, cli.run(new String[] {"log-suppress", "card.disk", "cohort:check_point:cp_messages", "14", "known noisy disk", "--yes"}));
            assertEquals(List.of("POST /api/v2/log-suppressions", "POST /api/v2/log-suppressions"), calls);
            assertEquals("{\"rule_key\":\"card.memory.dimm\",\"device_ids\":[\"FW-TANGO-04\",\"FW-JULIET-06\"],\"days\":30,\"reason\":\"known noisy slot\"}",
                    bodies.get(0));
            assertEquals("{\"rule_key\":\"card.disk\",\"scope\":\"COHORT\",\"vendor\":\"check_point\",\"source_key\":\"cp_messages\",\"days\":14,"
                    + "\"reason\":\"known noisy disk\"}", bodies.get(1));
            calls.clear();
            // no --yes and a malformed key are usage, never a call
            assertEquals(2, cli.run(new String[] {"log-suppress", "card.memory.dimm", "FW-TANGO-04", "30", "reason"}));
            assertEquals(2, cli.run(new String[] {"log-suppress", "card memory dimm", "FW-TANGO-04", "30", "reason", "--yes"}));
            assertTrue(calls.isEmpty(), calls.toString());
        } finally {
            server.stop(0);
        }
    }

    @Test
    void theUsageNamesTheCardIdsAndTheWeightOneRule() {
        PrintStream original = System.out;
        ByteArrayOutputStream captured = new ByteArrayOutputStream();
        System.setOut(new PrintStream(captured, true, StandardCharsets.UTF_8));
        try {
            LogSuppressionCli.printUsage();
        } finally {
            System.setOut(original);
        }
        String usage = captured.toString(StandardCharsets.UTF_8);
        assertTrue(usage.contains("card.memory.dimm") && usage.contains("card.disk"), usage);
        assertTrue(usage.contains("weight 1.0"), usage);
    }
}
