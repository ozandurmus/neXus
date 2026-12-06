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
 * {@code local-password-policy} and {@code local-password-policy-set}: the Password policy screen's read and save as commands
 * on the same route; a malformed command sends nothing (exit 2); the server's refusals keep their exit codes.
 */
class LocalPasswordPolicyCliTest {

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

    private NexusSessionCli session(Path home, HttpServer server) throws Exception {
        NexusSessionCli cli = new NexusSessionCli(home);
        cli.saveSession(new NexusSessionCli.Session("http://127.0.0.1:" + server.getAddress().getPort(), "opaque-cookie", "csrf-9"));
        return cli;
    }

    @Test
    void showReadsThePolicyWithAGet(@TempDir Path home) throws Exception {
        List<Seen> seen = new ArrayList<>();
        HttpServer server = serve(seen, 200, "{\"enabled\":false}".getBytes(StandardCharsets.UTF_8));
        try {
            assertEquals(0, session(home, server).run(new String[] {"local-password-policy"}));
            assertEquals(1, seen.size());
            assertEquals("GET /api/v2/config/local-password-policy", seen.get(0).method() + " " + seen.get(0).path());
        } finally {
            server.stop(0);
        }
    }

    @Test
    void setPutsExactlyTheNamedKeysWithTheirJsonTypes(@TempDir Path home) throws Exception {
        List<Seen> seen = new ArrayList<>();
        HttpServer server = serve(seen, 200, "{\"enabled\":true}".getBytes(StandardCharsets.UTF_8));
        try {
            NexusSessionCli cli = session(home, server);
            assertEquals(0, cli.run(new String[] {"local-password-policy-set", pair("enabled", "true"), pair("min_length", "14"), pair("require_symbol", "false"), pair("history_count", "0"), pair("max_age_days", "90")}));
            assertEquals(0, cli.run(new String[] {"local-password-policy-set", pair("require_upper", "true")}));
            assertEquals("PUT /api/v2/config/local-password-policy", seen.get(0).method() + " " + seen.get(0).path());
            assertEquals("csrf-9", seen.get(0).csrf());
            assertEquals("{\"enabled\":true,\"min_length\":14,\"require_symbol\":false,\"history_count\":0,\"max_age_days\":90}", seen.get(0).body());
            assertEquals("{\"require_upper\":true}", seen.get(1).body());
        } finally {
            server.stop(0);
        }
    }

    @Test
    void aMalformedCommandSendsNothingAndExitsTwo(@TempDir Path home) throws Exception {
        List<Seen> seen = new ArrayList<>();
        HttpServer server = serve(seen, 200, "{}".getBytes(StandardCharsets.UTF_8));
        try {
            NexusSessionCli cli = session(home, server);
            assertEquals(2, cli.run(new String[] {"local-password-policy-set"}));
            assertEquals(2, usage(cli, "bogus", "1"));
            assertEquals(2, usage(cli, "enabled", "yes"));
            assertEquals(2, usage(cli, "require_digit", "1"));
            assertEquals(2, usage(cli, "min_length", "abc"));
            assertEquals(2, usage(cli, "min_length", "12.5"));
            assertEquals(2, usage(cli, "history_count", "-1"));
            assertEquals(2, usage(cli, "max_age_days", ""));
            assertEquals(2, cli.run(new String[] {"local-password-policy-set", "min_length"}));
            assertEquals(2, cli.run(new String[] {"local-password-policy-set", pair("min_length", "12"), pair("min_length", "13")}));
            // a good key next to a bad one must not send the good one either
            assertEquals(2, cli.run(new String[] {"local-password-policy-set", pair("enabled", "true"), pair("max_age_days", "soon")}));
            assertEquals(2, cli.run(new String[] {"local-password-policy", "extra"}));
            assertTrue(seen.isEmpty());
        } finally {
            server.stop(0);
        }
    }

    @Test
    void serverRefusalsKeepTheirExitCodes(@TempDir Path home) throws Exception {
        for (int[] pair : new int[][] {{400, 1}, {403, 3}, {401, 3}}) {
            List<Seen> seen = new ArrayList<>();
            HttpServer server = serve(seen, pair[0], "{\"code\":\"LOCAL_PASSWORD_POLICY_INVALID\"}".getBytes(StandardCharsets.UTF_8));
            try {
                assertEquals(pair[1], session(home, server).run(new String[] {"local-password-policy-set", pair("min_length", "5")}));
            } finally {
                server.stop(0);
            }
        }
    }

    @Test
    void theUsageListsBothCommands() {
        PrintStream original = System.out;
        ByteArrayOutputStream captured = new ByteArrayOutputStream();
        try {
            System.setOut(new PrintStream(captured, true, StandardCharsets.UTF_8));
            NexusSessionCli.printUsage();
        } finally {
            System.setOut(original);
        }
        String usage = captured.toString(StandardCharsets.UTF_8);
        assertTrue(usage.contains(LocalPasswordPolicyCli.USAGE_SHOW));
        assertTrue(usage.contains(LocalPasswordPolicyCli.USAGE_SET));
    }

    private static String pair(String key, String value) {
        return key + "=" + value;
    }

    private static int usage(NexusSessionCli cli, String key, String value) throws Exception {
        return cli.run(new String[] {"local-password-policy-set", pair(key, value)});
    }
}
