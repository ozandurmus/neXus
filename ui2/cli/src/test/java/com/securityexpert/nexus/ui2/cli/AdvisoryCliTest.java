package com.securityexpert.nexus.ui2.cli;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import com.sun.net.httpserver.HttpServer;

/**
 * {@code advisory-fix-rule}: the screen's confirm and reject action as a command on the same route (contract A.9); the write
 * needs {@code --yes}; a malformed command sends nothing (exit 2); the server's refusals map to exit 1 and 3.
 */
class AdvisoryCliTest {

    private static final String ID = "checkpoint:CVE-2026-90002";
    private static final String HASH = "c".repeat(64);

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

    @Test
    void confirmAndRejectPostTheFiveValuesToTheSameRouteAsTheScreen(@TempDir Path home) throws Exception {
        List<Seen> seen = new ArrayList<>();
        HttpServer server = serve(seen, 200, "{\"state\":\"CONFIRMED\"}".getBytes(StandardCharsets.UTF_8));
        try {
            NexusSessionCli cli = new NexusSessionCli(home);
            cli.saveSession(new NexusSessionCli.Session("http://127.0.0.1:" + server.getAddress().getPort(), "opaque-cookie", "csrf-9"));
            assertEquals(0, cli.run(new String[] {"advisory-fix-rule", ID, "checkpoint:gaia-gateway", "R81.20", "166", HASH, "confirm", "--yes"}));
            assertEquals(0, cli.run(new String[] {"advisory-fix-rule", ID, "checkpoint:gaia-management", "R82", "126", HASH, "reject", "Vendor line reads as a mention", "--yes"}));
            assertEquals(List.of("POST /api/v2/lifecycle/advisories/checkpoint%3ACVE-2026-90002/fix-rule-decision",
                    "POST /api/v2/lifecycle/advisories/checkpoint%3ACVE-2026-90002/fix-rule-decision"),
                    seen.stream().map(s -> s.method() + " " + s.path()).toList());
            assertEquals("csrf-9", seen.get(0).csrf());
            assertEquals("{\"product_key\":\"checkpoint:gaia-gateway\",\"train\":\"R81.20\",\"take\":166,\"line_sha256\":\"" + HASH
                    + "\",\"decision\":\"CONFIRMED\"}", seen.get(0).body());
            assertEquals("{\"product_key\":\"checkpoint:gaia-management\",\"train\":\"R82\",\"take\":126,\"line_sha256\":\"" + HASH
                    + "\",\"decision\":\"REJECTED\",\"note\":\"Vendor line reads as a mention\"}", seen.get(1).body());
        } finally {
            server.stop(0);
        }
    }

    @Test
    void aMalformedOrUnconfirmedCommandSendsNothingAndExitsTwo(@TempDir Path home) throws Exception {
        List<Seen> seen = new ArrayList<>();
        HttpServer server = serve(seen, 200, "{}".getBytes(StandardCharsets.UTF_8));
        try {
            NexusSessionCli cli = new NexusSessionCli(home);
            cli.saveSession(new NexusSessionCli.Session("http://127.0.0.1:" + server.getAddress().getPort(), "c", "t"));
            // no --yes, a bad decision word, a bad hash, a bad take, a bad train, a bad advisory id, a missing value
            assertEquals(2, cli.run(new String[] {"advisory-fix-rule", ID, "checkpoint:gaia-gateway", "R81.20", "166", HASH, "confirm"}));
            assertEquals(2, cli.run(new String[] {"advisory-fix-rule", ID, "checkpoint:gaia-gateway", "R81.20", "166", HASH, "approve", "--yes"}));
            assertEquals(2, cli.run(new String[] {"advisory-fix-rule", ID, "checkpoint:gaia-gateway", "R81.20", "166", "abc", "confirm", "--yes"}));
            assertEquals(2, cli.run(new String[] {"advisory-fix-rule", ID, "checkpoint:gaia-gateway", "R81.20", "x", HASH, "confirm", "--yes"}));
            assertEquals(2, cli.run(new String[] {"advisory-fix-rule", ID, "checkpoint:gaia-gateway", "81.20", "166", HASH, "confirm", "--yes"}));
            assertEquals(2, cli.run(new String[] {"advisory-fix-rule", "../x", "checkpoint:gaia-gateway", "R81.20", "166", HASH, "confirm", "--yes"}));
            assertEquals(2, cli.run(new String[] {"advisory-fix-rule", ID, "checkpoint:gaia-gateway", "R81.20", "166", "confirm", "--yes"}));
            assertTrue(seen.isEmpty());
        } finally {
            server.stop(0);
        }
    }

    @Test
    void serverRefusalsKeepTheirExitCodes(@TempDir Path home) throws Exception {
        for (int[] pair : new int[][] {{409, 1}, {404, 1}, {403, 3}, {401, 3}}) {
            List<Seen> seen = new ArrayList<>();
            HttpServer server = serve(seen, pair[0], "{\"code\":\"FIX_RULE_STALE\"}".getBytes(StandardCharsets.UTF_8));
            try {
                NexusSessionCli cli = new NexusSessionCli(home);
                cli.saveSession(new NexusSessionCli.Session("http://127.0.0.1:" + server.getAddress().getPort(), "c", "t"));
                assertEquals(pair[1], cli.run(new String[] {"advisory-fix-rule", ID, "checkpoint:gaia-gateway", "R81.20", "166", HASH, "confirm", "--yes"}));
            } finally {
                server.stop(0);
            }
        }
    }

    @Test
    void theUsageListsTheCommand() {
        PrintStream original = System.out;
        ByteArrayOutputStream captured = new ByteArrayOutputStream();
        try {
            System.setOut(new PrintStream(captured, true, StandardCharsets.UTF_8));
            NexusSessionCli.printUsage();
        } finally {
            System.setOut(original);
        }
        assertTrue(captured.toString(StandardCharsets.UTF_8).contains(AdvisoryCli.USAGE), "NexusSessionCli.printUsage() lists advisory-fix-rule");
    }
}
