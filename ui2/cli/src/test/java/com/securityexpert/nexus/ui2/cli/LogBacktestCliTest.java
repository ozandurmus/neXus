package com.securityexpert.nexus.ui2.cli;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.sun.net.httpserver.HttpServer;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/** {@code log-backtest}: the Replay check card's one GET as a named command (standing directive {@code cli_parity_for_every_ui_action}). */
class LogBacktestCliTest {

    @Test
    void makesExactlyTheScreensGetAndPrintsTheBodyUnchanged(@TempDir Path home) throws Exception {
        String body = "{\"status\":\"OK\",\"truncated\":false,\"days_requested\":7}";
        List<String> requests = new ArrayList<>();
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/", exchange -> {
            requests.add(exchange.getRequestMethod() + " " + exchange.getRequestURI());
            byte[] bytes = body.getBytes(StandardCharsets.UTF_8);
            exchange.sendResponseHeaders(200, bytes.length);
            exchange.getResponseBody().write(bytes);
            exchange.close();
        });
        server.start();
        try {
            NexusSessionCli cli = new NexusSessionCli(home);
            cli.saveSession(new NexusSessionCli.Session("http://127.0.0.1:" + server.getAddress().getPort(), "opaque-cookie", "csrf-9"));
            int[] exit = new int[1];
            String[] out = RecordingServer.capture(() -> exit[0] = cli.run(new String[] {"log-backtest"}));
            assertEquals(0, exit[0]);
            assertEquals(body, out[0].strip());
            assertEquals(0, cli.run(new String[] {"log-backtest", "days=7"}));
            assertEquals(0, cli.run(new String[] {"log-backtest", "days=7", "budget_seconds=30"}));
            assertEquals(List.of("GET /api/v2/log-findings/backtest", "GET /api/v2/log-findings/backtest?days=7",
                    "GET /api/v2/log-findings/backtest?days=7&budget_seconds=30"), requests);
        } finally {
            server.stop(0);
        }
    }

    @Test
    void aMalformedArgumentSendsNothingAndAServerRefusalKeepsItsExitCode(@TempDir Path home) throws Exception {
        try (RecordingServer server = new RecordingServer(403, "{\"error\":\"ACTION_REFUSED\"}")) {
            NexusSessionCli cli = server.cli(home);
            assertEquals(2, cli.run(new String[] {"log-backtest", "days=seven"}));
            assertEquals(2, cli.run(new String[] {"log-backtest", "7"}));
            assertEquals(2, cli.run(new String[] {"log-backtest", "device=FW-TANGO-04"}));
            assertEquals(2, cli.run(new String[] {"log-backtest", "days=7", "days=8"}));
            assertEquals(2, cli.run(new String[] {"log-backtest", "days=../x"}));
            assertTrue(server.seen.isEmpty());
            assertEquals(3, cli.run(new String[] {"log-backtest", "days=30"}));
            assertEquals(1, server.seen.size());
        }
    }

    @Test
    void theUsageAndTheCommandTableNameTheCommand() throws Exception {
        assertTrue(RecordingServer.usageText().contains("log-backtest [days=N]"));
        assertTrue(RecordingServer.doc().contains("`log-backtest "), "NEXUS_CLI.md has a row for log-backtest");
    }
}
