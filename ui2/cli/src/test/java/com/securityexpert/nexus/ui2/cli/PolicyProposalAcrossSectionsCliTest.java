package com.securityexpert.nexus.ui2.cli;

import static org.junit.jupiter.api.Assertions.*;

import com.sun.net.httpserver.HttpServer;
import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * {@code policy-proposal --acrossSections}: the operator's explicit choice (decision record Q9) to also see the Check Point
 * moves that leave a section. Without the flag nothing is sent (the server's default, false, applies); with it, one query
 * value {@code acrossSections=true}, whatever its position; the output is the server's answer, which states its mode.
 */
class PolicyProposalAcrossSectionsCliTest {
    private static final String POLICY = "11111111-2222-4333-8444-555555555555";
    private static final Path CONTROLLER = Path.of("..", "service", "src", "main", "java", "com", "securityexpert", "nexus", "ui2", "service", "policy",
            "PolicyController.java");

    private interface Body { void run(NexusSessionCli cli, List<String> seenQueries) throws Exception; }

    private static void withServer(Path home, String answer, Body body) throws Exception {
        List<String> seen = new ArrayList<>();
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/", exchange -> {
            seen.add(exchange.getRequestURI().getPath() + "?" + exchange.getRequestURI().getRawQuery());
            byte[] out = answer.getBytes(StandardCharsets.UTF_8);
            exchange.sendResponseHeaders(200, out.length);
            exchange.getResponseBody().write(out);
            exchange.close();
        });
        server.start();
        try {
            new NexusSessionCli(home).saveSession(new NexusSessionCli.Session("http://127.0.0.1:" + server.getAddress().getPort(), "opaque-cookie", "csrf-9"));
            body.run(new NexusSessionCli(home), seen);
        } finally {
            server.stop(0);
        }
    }

    private static String run(NexusSessionCli cli, int expected, String... args) {
        PrintStream real = System.out;
        ByteArrayOutputStream captured = new ByteArrayOutputStream();
        System.setOut(new PrintStream(captured, true, StandardCharsets.UTF_8));
        try {
            assertEquals(expected, cli.run(args), String.join(" ", args));
        } finally {
            System.setOut(real);
        }
        return captured.toString(StandardCharsets.UTF_8);
    }

    @Test
    @DisplayName("the controller really takes the acrossSections parameter the flag sends")
    void theControllerParameterExists() throws Exception {
        String source = Files.readString(CONTROLLER, StandardCharsets.UTF_8);
        assertTrue(source.contains("@RequestParam(defaultValue = \"false\") String acrossSections"), "PolicyController no longer takes acrossSections; extend PolicyCli");
    }

    @Test
    @DisplayName("the flag sends acrossSections=true at any position, its absence sends nothing, and the answer is printed as received")
    void theFlagSendsTheChoiceAndEchoesTheServersMode(@TempDir Path home) throws Exception {
        withServer(home, "{\"acrossSections\":true,\"supported\":true}", (cli, seen) -> {
            String route = "/api/v2/policy/policies/" + POLICY + "/proposal";
            seen.clear();
            String plain = run(cli, 0, "policy-proposal", POLICY);
            assertEquals(List.of(route + "?null"), seen);
            seen.clear();
            String across = run(cli, 0, "policy-proposal", POLICY, "--acrossSections");
            assertEquals(List.of(route + "?acrossSections=true"), seen);
            assertTrue(across.contains("\"acrossSections\":true"), across);
            assertTrue(plain.contains("supported"), plain);
            seen.clear();
            run(cli, 0, "policy-proposal", POLICY, "30", "--acrossSections");
            run(cli, 0, "policy-proposal", "--acrossSections", POLICY, "30");
            run(cli, 0, "policy-proposal", POLICY, "-", "--acrossSections");
            assertEquals(List.of(route + "?days=30&acrossSections=true", route + "?days=30&acrossSections=true", route + "?acrossSections=true"), seen);
            seen.clear();
            // Usage errors still send nothing; the flag is no positional argument and no other command takes it.
            run(cli, 2, "policy-proposal", "--acrossSections");
            run(cli, 2, "policy-proposal", POLICY, "30", "extra", "--acrossSections");
            run(cli, 2, "policy-insights", POLICY, "0", "t", "g", "7", "--acrossSections");
            assertEquals(List.of(), seen);
        });
    }

    @Test
    @DisplayName("the usage text of policy-proposal names the flag")
    void theUsageNamesTheFlag() {
        PrintStream real = System.out;
        ByteArrayOutputStream captured = new ByteArrayOutputStream();
        System.setOut(new PrintStream(captured, true, StandardCharsets.UTF_8));
        try {
            PolicyCli.printUsage();
        } finally {
            System.setOut(real);
        }
        String usage = captured.toString(StandardCharsets.UTF_8);
        assertTrue(usage.contains("policy-proposal <policyId> [days] [--acrossSections]"), usage);
    }
}
