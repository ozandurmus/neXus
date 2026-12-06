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
 * SSH trust commands: the same four calls as Administration > SSH trust; a write needs {@code --yes}; the accept phrase is typed
 * by the operator and never supplied by the CLI; a malformed command sends nothing (exit 2); server refusals are printed with a
 * non-zero exit code.
 */
class SshTrustCliTest {

    private static final String PHRASE = "ACCEPT NEW SSH KEY";
    private static final String OBSERVATION = "obs 1/x";

    record Seen(String call, String csrf, String body) {
    }

    private HttpServer serve(List<Seen> seen, int status, byte[] answer) throws Exception {
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/", exchange -> {
            seen.add(new Seen(exchange.getRequestMethod() + " " + exchange.getRequestURI().getRawPath()
                    + (exchange.getRequestURI().getRawQuery() == null ? "" : "?" + exchange.getRequestURI().getRawQuery()),
                    exchange.getRequestHeaders().getFirst("X-CSRF-Token"),
                    new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8)));
            exchange.sendResponseHeaders(status, answer.length);
            exchange.getResponseBody().write(answer);
            exchange.close();
        });
        server.start();
        return server;
    }

    private NexusSessionCli login(HttpServer server, Path home) throws Exception {
        NexusSessionCli cli = new NexusSessionCli(home);
        cli.saveSession(new NexusSessionCli.Session("http://127.0.0.1:" + server.getAddress().getPort(), "opaque-cookie", "csrf-7"));
        return cli;
    }

    private static String out(Runnable action, boolean stderr) {
        PrintStream original = stderr ? System.err : System.out;
        ByteArrayOutputStream captured = new ByteArrayOutputStream();
        try {
            PrintStream stream = new PrintStream(captured, true, StandardCharsets.UTF_8);
            if (stderr) System.setErr(stream);
            else System.setOut(stream);
            action.run();
        } finally {
            if (stderr) System.setErr(original);
            else System.setOut(original);
        }
        return captured.toString(StandardCharsets.UTF_8);
    }

    @Test
    void listMakesOneGetAndPrintsTheBodyUnchanged(@TempDir Path home) throws Exception {
        List<Seen> seen = new ArrayList<>();
        String body = "{\"mode\":\"WARN\",\"observations\":[]}";
        HttpServer server = serve(seen, 200, body.getBytes(StandardCharsets.UTF_8));
        try {
            NexusSessionCli cli = login(server, home);
            int[] code = new int[2];
            String printed = out(() -> {
                try {
                    code[0] = cli.run(new String[] {"ssh-trust"});
                    code[1] = cli.run(new String[] {"ssh-trust", "dev 1/a"});
                } catch (RuntimeException e) {
                    throw e;
                }
            }, false);
            assertEquals(0, code[0]);
            assertEquals(0, code[1]);
            assertEquals(List.of("GET /api/v2/ssh-trust", "GET /api/v2/ssh-trust?device_id=dev%201%2Fa"), seen.stream().map(Seen::call).toList());
            assertEquals(body + System.lineSeparator() + body + System.lineSeparator(), printed);
            assertTrue(!printed.contains("opaque-cookie") && !printed.contains("csrf-7"));
        } finally {
            server.stop(0);
        }
    }

    @Test
    void modeNeedsYesAndAKnownWord(@TempDir Path home) throws Exception {
        List<Seen> seen = new ArrayList<>();
        HttpServer server = serve(seen, 200, "{}".getBytes(StandardCharsets.UTF_8));
        try {
            NexusSessionCli cli = login(server, home);
            assertEquals(2, cli.run(new String[] {"ssh-trust-mode", "strict"}));
            assertEquals(2, cli.run(new String[] {"ssh-trust-mode", "lenient", "--yes"}));
            assertEquals(2, cli.run(new String[] {"ssh-trust-mode", "STRICT", "--yes"}));
            assertEquals(2, cli.run(new String[] {"ssh-trust-mode", "--yes"}));
            assertTrue(seen.isEmpty());
            assertEquals(0, cli.run(new String[] {"ssh-trust-mode", "strict", "--yes"}));
            assertEquals(0, cli.run(new String[] {"ssh-trust-mode", "warn", "--yes"}));
            assertEquals(List.of("PUT /api/v2/ssh-trust/mode", "PUT /api/v2/ssh-trust/mode"), seen.stream().map(Seen::call).toList());
            assertEquals("{\"mode\":\"STRICT\"}", seen.get(0).body());
            assertEquals("{\"mode\":\"WARN\"}", seen.get(1).body());
            assertEquals("csrf-7", seen.get(0).csrf());
        } finally {
            server.stop(0);
        }
    }

    @Test
    void acceptPostsOnlyTheExactPhraseTheOperatorTyped(@TempDir Path home) throws Exception {
        List<Seen> seen = new ArrayList<>();
        HttpServer server = serve(seen, 200, "{\"state\":\"ACCEPTED\"}".getBytes(StandardCharsets.UTF_8));
        try {
            NexusSessionCli cli = login(server, home);
            assertEquals(2, cli.run(new String[] {"ssh-trust-accept", OBSERVATION, PHRASE}));
            assertEquals(2, cli.run(new String[] {"ssh-trust-accept", OBSERVATION, "--yes"}));
            assertEquals(2, cli.run(new String[] {"ssh-trust-accept", OBSERVATION, "accept new ssh key", "--yes"}));
            assertEquals(2, cli.run(new String[] {"ssh-trust-accept", OBSERVATION, "yes", "--yes"}));
            assertEquals(2, cli.run(new String[] {"ssh-trust-accept", OBSERVATION}));
            assertTrue(seen.isEmpty());
            assertEquals(0, cli.run(new String[] {"ssh-trust-accept", OBSERVATION, PHRASE, "--yes"}));
            assertEquals(List.of("POST /api/v2/ssh-trust/observations/obs%201%2Fx/accept"), seen.stream().map(Seen::call).toList());
            assertEquals("{\"confirmation\":\"" + PHRASE + "\"}", seen.get(0).body());
        } finally {
            server.stop(0);
        }
    }

    @Test
    void rejectNeedsYesAndPostsWithoutABody(@TempDir Path home) throws Exception {
        List<Seen> seen = new ArrayList<>();
        HttpServer server = serve(seen, 200, "{}".getBytes(StandardCharsets.UTF_8));
        try {
            NexusSessionCli cli = login(server, home);
            assertEquals(2, cli.run(new String[] {"ssh-trust-reject", OBSERVATION}));
            assertEquals(2, cli.run(new String[] {"ssh-trust-reject", "--yes"}));
            assertTrue(seen.isEmpty());
            assertEquals(0, cli.run(new String[] {"ssh-trust-reject", OBSERVATION, "--yes"}));
            assertEquals(List.of("POST /api/v2/ssh-trust/observations/obs%201%2Fx/reject"), seen.stream().map(Seen::call).toList());
            assertEquals("", seen.get(0).body());
        } finally {
            server.stop(0);
        }
    }

    @Test
    void serverRefusalsArePrintedWithANonZeroExitCode(@TempDir Path home) throws Exception {
        String[][] answers = {{"409", "{\"code\":\"OBSERVATION_STALE_OR_MISSING\"}"}, {"409", "{\"code\":\"TRUST_RESOLUTION_FAILED\"}"},
                {"400", "{\"code\":\"EXPLICIT_CONFIRMATION_REQUIRED\"}"}, {"400", "{\"code\":\"INVALID_MODE\"}"}, {"403", "{\"code\":\"FORBIDDEN\"}"}};
        for (String[] answer : answers) {
            List<Seen> seen = new ArrayList<>();
            HttpServer server = serve(seen, Integer.parseInt(answer[0]), answer[1].getBytes(StandardCharsets.UTF_8));
            try {
                NexusSessionCli cli = login(server, home);
                int[] code = new int[1];
                String printed = out(() -> {
                    try {
                        code[0] = cli.run(new String[] {"ssh-trust-accept", "o1", PHRASE, "--yes"});
                    } catch (RuntimeException e) {
                        throw e;
                    }
                }, true);
                assertEquals("403".equals(answer[0]) ? 3 : 1, code[0]);
                assertTrue(printed.contains(answer[1]), printed);
            } finally {
                server.stop(0);
            }
        }
    }

    @Test
    void theUsageListsEveryCommand() {
        String usage = out(NexusSessionCli::printUsage, false);
        for (String command : List.of(SshTrustCli.USAGE_LIST, SshTrustCli.USAGE_MODE, SshTrustCli.USAGE_ACCEPT, SshTrustCli.USAGE_REJECT)) {
            assertTrue(usage.contains(command), command);
        }
    }
}
