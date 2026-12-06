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

/** {@code overview}, {@code search} and {@code security-scan-summary}: one GET each, the server body printed unchanged. */
class PlatformReadCliTest {

    private static final String BODY = "{\"devices\":[],\"settings\":[],\"evidence\":[]}";

    private HttpServer serve(List<String> seen) throws Exception {
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/", exchange -> {
            seen.add(exchange.getRequestMethod() + " " + exchange.getRequestURI().getRawPath()
                    + (exchange.getRequestURI().getRawQuery() == null ? "" : "?" + exchange.getRequestURI().getRawQuery()));
            byte[] bytes = BODY.getBytes(StandardCharsets.UTF_8);
            exchange.sendResponseHeaders(200, bytes.length);
            exchange.getResponseBody().write(bytes);
            exchange.close();
        });
        server.start();
        return server;
    }

    private NexusSessionCli login(HttpServer server, Path home) throws Exception {
        NexusSessionCli cli = new NexusSessionCli(home);
        cli.saveSession(new NexusSessionCli.Session("http://127.0.0.1:" + server.getAddress().getPort(), "opaque-cookie", "csrf-3"));
        return cli;
    }

    private static String stdout(Runnable action) {
        PrintStream original = System.out;
        ByteArrayOutputStream captured = new ByteArrayOutputStream();
        try {
            System.setOut(new PrintStream(captured, true, StandardCharsets.UTF_8));
            action.run();
        } finally {
            System.setOut(original);
        }
        return captured.toString(StandardCharsets.UTF_8);
    }

    @Test
    void overviewAndScanSummaryEachMakeTheirOneGet(@TempDir Path home) throws Exception {
        List<String> seen = new ArrayList<>();
        HttpServer server = serve(seen);
        try {
            NexusSessionCli cli = login(server, home);
            int[] code = new int[2];
            String printed = stdout(() -> {
                try {
                    code[0] = cli.run(new String[] {"overview"});
                    code[1] = cli.run(new String[] {"security-scan-summary"});
                } catch (RuntimeException e) {
                    throw e;
                }
            });
            assertEquals(0, code[0]);
            assertEquals(0, code[1]);
            assertEquals(List.of("GET /api/v2/overview", "GET /api/v2/security/scan-summary/latest"), seen);
            assertEquals(BODY + System.lineSeparator() + BODY + System.lineSeparator(), printed);
            assertTrue(!printed.contains("opaque-cookie") && !printed.contains("csrf-3"));
            assertEquals(2, cli.run(new String[] {"overview", "extra"}));
            assertEquals(2, cli.run(new String[] {"security-scan-summary", "extra"}));
            assertEquals(2, seen.size());
        } finally {
            server.stop(0);
        }
    }

    @Test
    void searchEncodesTheQueryAndKeepsTheScreensDefaults(@TempDir Path home) throws Exception {
        List<String> seen = new ArrayList<>();
        HttpServer server = serve(seen);
        try {
            NexusSessionCli cli = login(server, home);
            String[] printed = new String[1];
            printed[0] = stdout(() -> {
                try {
                    cli.run(new String[] {"search", "FW-TANGO-04 a/b"});
                    cli.run(new String[] {"search", "192.0.2.7", "5"});
                    cli.run(new String[] {"search", "198.51.100.0/24", "50", "routes", "100"});
                    cli.run(new String[] {"search", "x", "10", "interfaces"});
                } catch (RuntimeException e) {
                    throw e;
                }
            });
            assertEquals(List.of("GET /api/v2/search?q=FW-TANGO-04%20a%2Fb&limit=20",
                    "GET /api/v2/search?q=192.0.2.7&limit=5",
                    "GET /api/v2/search?q=198.51.100.0%2F24&limit=50&group=routes&offset=100",
                    "GET /api/v2/search?q=x&limit=10&group=interfaces&offset=0"), seen);
            assertEquals(4, printed[0].split(System.lineSeparator()).length);
            assertTrue(printed[0].startsWith(BODY + System.lineSeparator()));
        } finally {
            server.stop(0);
        }
    }

    @Test
    void aBadSearchIsAUsageErrorBeforeAnyCall(@TempDir Path home) throws Exception {
        List<String> seen = new ArrayList<>();
        HttpServer server = serve(seen);
        try {
            NexusSessionCli cli = login(server, home);
            assertEquals(2, cli.run(new String[] {"search"}));
            assertEquals(2, cli.run(new String[] {"search", ""}));
            assertEquals(2, cli.run(new String[] {"search", "  "}));
            assertEquals(2, cli.run(new String[] {"search", "x", "many"}));
            assertEquals(2, cli.run(new String[] {"search", "x", "0"}));
            assertEquals(2, cli.run(new String[] {"search", "x", "10", "devices"}));
            assertEquals(2, cli.run(new String[] {"search", "x", "10", "routes", "-1"}));
            assertEquals(2, cli.run(new String[] {"search", "x", "10", "routes", "1", "extra"}));
            assertTrue(seen.isEmpty());
        } finally {
            server.stop(0);
        }
    }

    @Test
    void theUsageListsEveryCommand() {
        String usage = stdout(NexusSessionCli::printUsage);
        for (String command : List.of(PlatformReadCli.USAGE_OVERVIEW, PlatformReadCli.USAGE_SEARCH, PlatformReadCli.USAGE_SCAN)) {
            assertTrue(usage.contains(command), command);
        }
    }
}
