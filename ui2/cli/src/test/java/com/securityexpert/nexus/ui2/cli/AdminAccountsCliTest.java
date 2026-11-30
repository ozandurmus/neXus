package com.securityexpert.nexus.ui2.cli;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.sun.net.httpserver.HttpServer;
import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * CLI parity for the stored administrator accounts (ADM-01, standing directive {@code cli_parity_for_every_ui_action}):
 * {@code admin-accounts [--device <id>] [--csv]} sends exactly the two routes the device screen and the fleet list use, with
 * {@code ?format=csv} for the CSV form, and adds nothing of its own.
 */
class AdminAccountsCliTest {

    private record Seen(String method, String route, String query) {}

    private interface Body {
        void run(NexusSessionCli cli, List<Seen> seen) throws Exception;
    }

    private static void withServer(Path home, String answer, Body body) throws Exception {
        List<Seen> seen = new ArrayList<>();
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/", exchange -> {
            seen.add(new Seen(exchange.getRequestMethod(), exchange.getRequestURI().getPath(), exchange.getRequestURI().getRawQuery()));
            byte[] bytes = answer.getBytes(StandardCharsets.UTF_8);
            exchange.sendResponseHeaders(200, bytes.length);
            exchange.getResponseBody().write(bytes);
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

    private static Seen one(NexusSessionCli cli, List<Seen> seen, String... args) {
        seen.clear();
        assertEquals(0, cli.run(args), String.join(" ", args));
        assertEquals(1, seen.size());
        return seen.get(0);
    }

    @Test
    @DisplayName("the fleet, one device and the CSV form each send their own GET route and nothing else")
    void routes(@TempDir Path home) throws Exception {
        withServer(home, "{\"devices\":[]}", (cli, seen) -> {
            assertEquals(new Seen("GET", "/configuration/admin-accounts", null), one(cli, seen, "admin-accounts"));
            assertEquals(new Seen("GET", "/configuration/admin-accounts", "format=csv"), one(cli, seen, "admin-accounts", "--csv"));
            assertEquals(new Seen("GET", "/devices/dev-7/configuration/admin-accounts", null),
                    one(cli, seen, "admin-accounts", "--device", "dev-7"));
            assertEquals(new Seen("GET", "/devices/dev-7/configuration/admin-accounts", "format=csv"),
                    one(cli, seen, "admin-accounts", "--csv", "--device", "dev-7"));
        });
    }

    @Test
    @DisplayName("usage errors exit 2 and send nothing")
    void usageErrors(@TempDir Path home) throws Exception {
        PrintStream err = System.err;
        try {
            withServer(home, "{}", (cli, seen) -> {
                for (String[] args : List.of(new String[] {"admin-accounts", "--device"},
                        new String[] {"admin-accounts", "--device", "a", "--device", "b"},
                        new String[] {"admin-accounts", "dev-7"}, new String[] {"admin-accounts", "--json"})) {
                    ByteArrayOutputStream stderr = new ByteArrayOutputStream();
                    System.setErr(new PrintStream(stderr, true, StandardCharsets.UTF_8));
                    int code = cli.run(args);
                    System.setErr(err);
                    assertEquals(2, code, String.join(" ", args));
                    assertTrue(stderr.toString(StandardCharsets.UTF_8).startsWith("usage: "), String.join(" ", args));
                }
                assertEquals(List.of(), seen, "a usage error must not reach the server");
            });
        } finally {
            System.setErr(err);
        }
    }
}
