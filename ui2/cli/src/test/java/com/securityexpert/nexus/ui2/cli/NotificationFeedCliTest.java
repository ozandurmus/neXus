package com.securityexpert.nexus.ui2.cli;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import com.sun.net.httpserver.HttpServer;

/**
 * {@code notification-feed} and {@code notification-read}: the rail footer bell's list, Mark read and Mark all read as
 * commands on the same two routes; the write needs {@code --yes} and a dry run sends nothing; a malformed command sends
 * nothing (exit 2); the server's refusals map to exit 1 and 3.
 */
class NotificationFeedCliTest {

    private static final String FEED = "{\"notifications\":["
            + "{\"notification_id\":\"ntf-1\",\"device_id\":\"d-1\",\"run_id\":\"r-1\",\"kind\":\"configuration_override_detected\","
            + "\"summary\":\"FW-TANGO-04: 2 {local} overrides\",\"override_paths\":[\"zone/zone/zn-1\",\"address/address/h-1\"],"
            + "\"created_at\":\"2026-12-05T10:00:00Z\",\"read_at\":null},"
            + "{\"notification_id\":\"ntf-2\",\"device_id\":\"d-2\",\"run_id\":\"r-2\",\"kind\":\"configuration_override_detected\","
            + "\"summary\":\"text \\\"read_at\\\":null inside a summary\",\"override_paths\":[],"
            + "\"created_at\":\"2026-12-05T09:00:00Z\",\"read_at\":\"2026-12-05T09:30:00Z\"},"
            + "{\"notification_id\":\"ntf-3\",\"device_id\":\"d-3\",\"run_id\":\"r-3\",\"kind\":\"configuration_override_detected\","
            + "\"summary\":\"FW-JULIET-06: 1 override\",\"override_paths\":[\"zone/zone/zn-2\"],"
            + "\"created_at\":\"2026-12-05T08:00:00Z\",\"read_at\":null}]}";

    record Seen(String method, String path, String csrf, String body) {
    }

    private HttpServer serve(List<Seen> seen, int status, String answer) throws Exception {
        byte[] bytes = answer.getBytes(StandardCharsets.UTF_8);
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/", exchange -> {
            seen.add(new Seen(exchange.getRequestMethod(), exchange.getRequestURI().getRawPath(),
                    exchange.getRequestHeaders().getFirst("X-CSRF-Token"),
                    new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8)));
            exchange.sendResponseHeaders(status, bytes.length);
            exchange.getResponseBody().write(bytes);
            exchange.close();
        });
        server.start();
        return server;
    }

    private static NexusSessionCli cli(Path home, HttpServer server) throws Exception {
        NexusSessionCli cli = new NexusSessionCli(home);
        cli.saveSession(new NexusSessionCli.Session("http://127.0.0.1:" + server.getAddress().getPort(), "opaque-cookie", "csrf-9"));
        return cli;
    }

    private record Captured(int exit, String out, String err) {
    }

    private static Captured capture(java.util.concurrent.Callable<Integer> run) throws Exception {
        PrintStream originalOut = System.out;
        PrintStream originalErr = System.err;
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        ByteArrayOutputStream err = new ByteArrayOutputStream();
        try {
            System.setOut(new PrintStream(out, true, StandardCharsets.UTF_8));
            System.setErr(new PrintStream(err, true, StandardCharsets.UTF_8));
            int exit = run.call();
            return new Captured(exit, out.toString(StandardCharsets.UTF_8), err.toString(StandardCharsets.UTF_8));
        } finally {
            System.setOut(originalOut);
            System.setErr(originalErr);
        }
    }

    @Test
    void theFeedIsTheListRouteAsServed(@TempDir Path home) throws Exception {
        List<Seen> seen = new ArrayList<>();
        HttpServer server = serve(seen, 200, FEED);
        try {
            NexusSessionCli cli = cli(home, server);
            Captured result = capture(() -> cli.run(new String[] {"notification-feed"}));
            assertEquals(0, result.exit());
            assertEquals(FEED, result.out().strip());
            assertEquals(1, seen.size());
            assertEquals("GET /notifications", seen.get(0).method() + " " + seen.get(0).path());
        } finally {
            server.stop(0);
        }
    }

    @Test
    void unreadKeepsTheRowsWithoutAReadTimeAndSaysOfTheNewest(@TempDir Path home) throws Exception {
        List<Seen> seen = new ArrayList<>();
        HttpServer server = serve(seen, 200, FEED);
        try {
            NexusSessionCli cli = cli(home, server);
            Captured result = capture(() -> cli.run(new String[] {"notification-feed", "--unread"}));
            assertEquals(0, result.exit());
            assertTrue(result.out().contains("\"notification_id\":\"ntf-1\""));
            assertTrue(result.out().contains("\"notification_id\":\"ntf-3\""));
            assertFalse(result.out().contains("\"notification_id\":\"ntf-2\""), "a read row is filtered out, whatever its summary says");
            assertTrue(result.out().contains("FW-TANGO-04: 2 {local} overrides"), "braces in a summary do not split a row");
            assertTrue(result.err().contains("2 unread of the newest 3 notifications"), result.err());
            assertEquals(List.of("GET /notifications"), seen.stream().map(s -> s.method() + " " + s.path()).toList());
        } finally {
            server.stop(0);
        }
    }

    @Test
    void anAnswerThatIsNotAListIsUnknownNeverNoNotifications(@TempDir Path home) throws Exception {
        HttpServer server = serve(new ArrayList<>(), 200, "{\"something\":\"else\"}");
        try {
            NexusSessionCli cli = cli(home, server);
            Captured result = capture(() -> cli.run(new String[] {"notification-feed", "--unread"}));
            assertEquals(1, result.exit());
            assertTrue(result.err().startsWith("UNKNOWN:"), result.err());
        } finally {
            server.stop(0);
        }
    }

    @Test
    void markReadPostsTheIdsAndAllLikeThePopover(@TempDir Path home) throws Exception {
        List<Seen> seen = new ArrayList<>();
        HttpServer server = serve(seen, 200, "{\"marked\":2,\"already_read\":0,\"unknown\":0}");
        try {
            NexusSessionCli cli = cli(home, server);
            Captured byId = capture(() -> cli.run(new String[] {"notification-read", "ntf-1", "ntf-3", "--yes"}));
            assertEquals(0, byId.exit());
            assertEquals("{\"marked\":2,\"already_read\":0,\"unknown\":0}", byId.out().strip());
            assertEquals(0, capture(() -> cli.run(new String[] {"notification-read", "--all", "--yes"})).exit());
            assertEquals(List.of("POST /notifications/read", "POST /notifications/read"),
                    seen.stream().map(s -> s.method() + " " + s.path()).toList());
            assertEquals("csrf-9", seen.get(0).csrf());
            assertEquals("{\"notification_ids\":[\"ntf-1\",\"ntf-3\"]}", seen.get(0).body());
            assertEquals("{\"all\":true}", seen.get(1).body());
        } finally {
            server.stop(0);
        }
    }

    @Test
    void withoutYesItIsADryRunAndSendsNothing(@TempDir Path home) throws Exception {
        List<Seen> seen = new ArrayList<>();
        HttpServer server = serve(seen, 200, "{}");
        try {
            NexusSessionCli cli = cli(home, server);
            Captured one = capture(() -> cli.run(new String[] {"notification-read", "ntf-1"}));
            Captured all = capture(() -> cli.run(new String[] {"notification-read", "--all"}));
            assertEquals(0, one.exit());
            assertEquals(0, all.exit());
            assertTrue(one.out().contains("Dry run: would mark 1 notification read"), one.out());
            assertTrue(all.out().contains("would mark every unread notification read"), all.out());
            assertTrue(one.out().contains("one per installation"));
            assertTrue(seen.isEmpty(), "a dry run makes no call");
        } finally {
            server.stop(0);
        }
    }

    @Test
    void aMalformedCommandSendsNothingAndExitsTwo(@TempDir Path home) throws Exception {
        List<Seen> seen = new ArrayList<>();
        HttpServer server = serve(seen, 200, "{}");
        try {
            NexusSessionCli cli = cli(home, server);
            assertEquals(2, capture(() -> cli.run(new String[] {"notification-read", "--yes"})).exit());
            assertEquals(2, capture(() -> cli.run(new String[] {"notification-read", "--all", "ntf-1", "--yes"})).exit());
            assertEquals(2, capture(() -> cli.run(new String[] {"notification-read", "ntf-1", "ntf-1", "--yes"})).exit());
            assertEquals(2, capture(() -> cli.run(new String[] {"notification-read", "bad id", "--yes"})).exit());
            assertEquals(2, capture(() -> cli.run(new String[] {"notification-read", "a\"b", "--yes"})).exit());
            String[] tooMany = new String[103];
            tooMany[0] = "notification-read";
            for (int i = 1; i < 102; i++) tooMany[i] = "ntf-" + i;
            tooMany[102] = "--yes";
            assertEquals(2, capture(() -> cli.run(tooMany)).exit());
            assertEquals(2, capture(() -> cli.run(new String[] {"notification-feed", "--all"})).exit());
            assertEquals(2, capture(() -> cli.run(new String[] {"notification-feed", "--unread", "x"})).exit());
            assertTrue(seen.isEmpty());
        } finally {
            server.stop(0);
        }
    }

    @Test
    void serverRefusalsKeepTheirExitCodes(@TempDir Path home) throws Exception {
        for (int[] pair : new int[][] {{400, 1}, {403, 3}, {401, 3}}) {
            HttpServer server = serve(new ArrayList<>(), pair[0], "{\"error\":\"WRONG_ROLE\"}");
            try {
                NexusSessionCli cli = cli(home, server);
                assertEquals(pair[1], capture(() -> cli.run(new String[] {"notification-read", "ntf-1", "--yes"})).exit());
                assertEquals(pair[1], capture(() -> cli.run(new String[] {"notification-feed"})).exit());
            } finally {
                server.stop(0);
            }
        }
    }

    @Test
    void theUsageAndTheCliDocListTheCommands() throws Exception {
        Captured usage = capture(() -> {
            NexusSessionCli.printUsage();
            return 0;
        });
        assertTrue(usage.out().contains(NotificationFeedCli.FEED_USAGE), "printUsage lists notification-feed");
        assertTrue(usage.out().contains("notification-read <id>... --yes"), "printUsage lists notification-read");
        Path doc = Path.of("..", "..", "docs", "design", "NEXUS_CLI.md");
        if (Files.exists(doc)) {
            String text = Files.readString(doc);
            assertTrue(text.contains("`notification-feed [--unread]`"));
            assertTrue(text.contains("`notification-read --all --yes`"));
        }
    }
}
