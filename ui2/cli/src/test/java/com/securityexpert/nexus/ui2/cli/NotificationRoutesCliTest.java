package com.securityexpert.nexus.ui2.cli;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.sun.net.httpserver.HttpServer;
import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.ArrayList;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * CLI parity for the per-type rows of Administration > Notifications (NOTIFICATION_ROUTING_CONTRACT section 5): list, switch,
 * recipients and the per-type test mail go through the screen's own routes and change nothing else.
 */
class NotificationRoutesCliTest {

    private record Seen(String method, String path, String body, String csrf) {
    }

    private record Result(int exit, String out, String err) {
    }

    private static final List<String> TYPES = NotificationRoutesCli.TYPES;

    private static final String HEAD = "{\"syslog_enabled\":false,\"smtp_enabled\":true,\"smtp_host\":\"relay.example.test\",\"smtp_port\":587,"
            + "\"smtp_to\":\"ops@example.test\",\"mail_mode\":\"per_type\",\"smtp_credential_ref\":null,\"routes\":[";
    private static final String TAIL = "],\"notification_identity\":\"masked\"}";

    private static String route(String type, boolean enabled, String recipients, String lastSent, String lastError) {
        return "{\"type\":\"" + type + "\",\"enabled\":" + enabled + ",\"recipients\":" + (recipients == null ? "null" : "\"" + recipients + "\"")
                + ",\"last_sent_at\":" + (lastSent == null ? "null" : "\"" + lastSent + "\"")
                + ",\"last_error\":" + (lastError == null ? "null" : "\"" + lastError + "\"") + "}";
    }

    private static String stored() {
        List<String> rows = new ArrayList<>();
        for (String type : TYPES) {
            rows.add(switch (type) {
                case "job_failure" -> route(type, true, "noc@example.test,duty@example.test", "2026-12-08T10:15:00Z", null);
                case "device_health" -> route(type, false, "", null, "relay refused the recipient 192.0.2.7");
                default -> route(type, true, "", null, null);
            });
        }
        return HEAD + String.join(",", rows) + TAIL;
    }

    private static HttpServer serve(List<Seen> seen, int getStatus, String stored, String mailAnswer) throws Exception {
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/", exchange -> {
            String body = new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8);
            seen.add(new Seen(exchange.getRequestMethod(), exchange.getRequestURI().toString(), body,
                    exchange.getRequestHeaders().getFirst("X-CSRF-Token")));
            int status = 200;
            String answer = body;
            if ("GET".equals(exchange.getRequestMethod())) {
                status = getStatus;
                answer = stored;
            } else if (exchange.getRequestURI().getPath().endsWith("/test-mail")) {
                answer = mailAnswer;
            }
            byte[] response = answer.getBytes(StandardCharsets.UTF_8);
            exchange.sendResponseHeaders(status, response.length);
            exchange.getResponseBody().write(response);
            exchange.close();
        });
        server.start();
        return server;
    }

    private static Result run(Path home, HttpServer server, String... args) throws Exception {
        NexusSessionCli cli = new NexusSessionCli(home);
        cli.saveSession(new NexusSessionCli.Session("http://127.0.0.1:" + server.getAddress().getPort(), "opaque-cookie", "csrf-token-1"));
        ByteArrayOutputStream out = new ByteArrayOutputStream();
        ByteArrayOutputStream err = new ByteArrayOutputStream();
        PrintStream oldOut = System.out;
        PrintStream oldErr = System.err;
        try {
            System.setOut(new PrintStream(out, true, StandardCharsets.UTF_8));
            System.setErr(new PrintStream(err, true, StandardCharsets.UTF_8));
            int exit = cli.run(args);
            return new Result(exit, out.toString(StandardCharsets.UTF_8), err.toString(StandardCharsets.UTF_8));
        } finally {
            System.setOut(oldOut);
            System.setErr(oldErr);
        }
    }

    @Test
    void theListPrintsAllThirteenTypesInOrderWithTheScreensWords(@TempDir Path home) throws Exception {
        List<Seen> seen = new CopyOnWriteArrayList<>();
        HttpServer server = serve(seen, 200, stored(), "{}");
        try {
            Result result = run(home, server, "notifications-routes");
            assertEquals(0, result.exit());
            String[] lines = result.out().strip().split("\n");
            assertEquals(13, lines.length);
            for (int i = 0; i < TYPES.size(); i++) assertTrue(lines[i].startsWith(TYPES.get(i) + " "), lines[i]);
            assertTrue(lines[0].contains("enabled: yes") && lines[0].contains("recipients: default recipients")
                    && lines[0].contains("last sent: never") && lines[0].contains("last error: none"), lines[0]);
            String jobFailure = lines[TYPES.indexOf("job_failure")];
            assertTrue(jobFailure.contains("recipients: noc@example.test,duty@example.test")
                    && jobFailure.contains("last sent: 2026-12-08T10:15:00Z"), jobFailure);
            String deviceHealth = lines[TYPES.indexOf("device_health")];
            assertTrue(deviceHealth.contains("enabled: no") && deviceHealth.contains("last error: relay refused the recipient 192.0.2.7"), deviceHealth);
            assertEquals(List.of("GET /api/v2/config/notifications"), seen.stream().map(s -> s.method() + " " + s.path()).toList());
        } finally {
            server.stop(0);
        }
    }

    @Test
    void aListThatCannotBeReadIsPrintedAndNeverShownAsNoTypes(@TempDir Path home) throws Exception {
        List<Seen> seen = new CopyOnWriteArrayList<>();
        HttpServer server = serve(seen, 403, "{\"error\":\"forbidden\"}", "{}");
        try {
            Result result = run(home, server, "notifications-routes");
            assertNotEquals(0, result.exit());
            assertTrue(result.err().contains("HTTP 403") && result.err().contains("forbidden"), result.err());
            assertEquals("", result.out());
        } finally {
            server.stop(0);
        }
        server = serve(seen, 200, "{\"smtp_enabled\":true}", "{}");
        try {
            Result result = run(home, server, "notifications-routes");
            assertEquals(1, result.exit());
            assertEquals("", result.out());
            assertTrue(result.err().contains("UNKNOWN"), result.err());
        } finally {
            server.stop(0);
        }
    }

    @Test
    void switchingOneTypeOffChangesOnlyThatRoutesEnabledValue(@TempDir Path home) throws Exception {
        List<Seen> seen = new CopyOnWriteArrayList<>();
        String stored = stored();
        HttpServer server = serve(seen, 200, stored, "{}");
        try {
            Result result = run(home, server, "notifications-route", "backup_failure", "enabled=false");
            assertEquals(0, result.exit(), result.err());
            assertEquals(2, seen.size());
            Seen put = seen.get(1);
            assertEquals("PUT", put.method());
            assertEquals("/api/v2/config/notifications", put.path());
            assertEquals("csrf-token-1", put.csrf());
            String before = route("backup_failure", true, "", null, null);
            assertEquals(stored.replace(before, route("backup_failure", false, "", null, null)), put.body());
            assertTrue(result.out().startsWith("backup_failure") && result.out().contains("enabled: no")
                    && result.out().contains("recipients: default recipients"), result.out());
        } finally {
            server.stop(0);
        }
    }

    @Test
    void recipientsAreSetAndTheWordDefaultClearsThem(@TempDir Path home) throws Exception {
        List<Seen> seen = new CopyOnWriteArrayList<>();
        String stored = stored();
        HttpServer server = serve(seen, 200, stored, "{}");
        try {
            Result result = run(home, server, "notifications-route", "security_scan", "recipients=sec@example.test,soc@example.test");
            assertEquals(0, result.exit(), result.err());
            assertEquals(stored.replace(route("security_scan", true, "", null, null),
                    route("security_scan", true, "sec@example.test,soc@example.test", null, null)), seen.get(1).body());
            assertTrue(result.out().contains("recipients: sec@example.test,soc@example.test"), result.out());
            seen.clear();
            result = run(home, server, "notifications-route", "job_failure", "recipients=default");
            assertEquals(0, result.exit(), result.err());
            assertEquals(stored.replace(route("job_failure", true, "noc@example.test,duty@example.test", "2026-12-08T10:15:00Z", null),
                    route("job_failure", true, "", "2026-12-08T10:15:00Z", null)), seen.get(1).body());
            assertTrue(result.out().contains("recipients: default recipients"), result.out());
        } finally {
            server.stop(0);
        }
    }

    @Test
    void bothKeysTogetherChangeBothValuesAndNothingElse(@TempDir Path home) throws Exception {
        List<Seen> seen = new CopyOnWriteArrayList<>();
        String stored = stored();
        HttpServer server = serve(seen, 200, stored, "{}");
        try {
            Result result = run(home, server, "notifications-route", "device_health", "recipients=net@example.test", "enabled=true");
            assertEquals(0, result.exit(), result.err());
            assertEquals(stored.replace(route("device_health", false, "", null, "relay refused the recipient 192.0.2.7"),
                    route("device_health", true, "net@example.test", null, "relay refused the recipient 192.0.2.7")), seen.get(1).body());
        } finally {
            server.stop(0);
        }
    }

    @Test
    void aMalformedCommandMakesNoCallAtAll(@TempDir Path home) throws Exception {
        List<Seen> seen = new CopyOnWriteArrayList<>();
        HttpServer server = serve(seen, 200, stored(), "{}");
        try {
            Result unknown = run(home, server, "notifications-route", "nonsense", "enabled=false");
            assertEquals(2, unknown.exit());
            assertTrue(unknown.err().contains("backup_failure") && unknown.err().contains("log_finding_critical"), unknown.err());
            assertEquals(2, run(home, server, "notifications-route", "backup_failure", "enabled=false", "enabled=true").exit());
            assertEquals(2, run(home, server, "notifications-route", "backup_failure", "recipients=a@b.test", "recipients=default").exit());
            assertEquals(2, run(home, server, "notifications-route", "backup_failure", "enabled=maybe").exit());
            assertEquals(2, run(home, server, "notifications-route", "backup_failure").exit());
            assertEquals(2, run(home, server, "notifications-route", "backup_failure", "mode=x").exit());
            assertEquals(2, run(home, server, "notifications-route", "backup_failure", "recipients=").exit());
            assertEquals(2, run(home, server, "notifications-routes", "extra").exit());
            assertEquals(List.of(), seen);
        } finally {
            server.stop(0);
        }
    }

    @Test
    void aTypeMissingFromTheStoredDocumentSendsNothing(@TempDir Path home) throws Exception {
        List<Seen> seen = new CopyOnWriteArrayList<>();
        String stored = stored().replace(route("backup_failure", true, "", null, null) + ",", "");
        HttpServer server = serve(seen, 200, stored, "{}");
        try {
            Result result = run(home, server, "notifications-route", "backup_failure", "enabled=false");
            assertEquals(1, result.exit());
            assertTrue(result.err().contains("route backup_failure not found in the saved settings"), result.err());
            assertEquals(List.of("GET"), seen.stream().map(Seen::method).toList());
        } finally {
            server.stop(0);
        }
    }

    @Test
    void aTypeStoredTwiceIsNotGuessedAt(@TempDir Path home) throws Exception {
        List<Seen> seen = new CopyOnWriteArrayList<>();
        String row = route("backup_failure", true, "", null, null);
        HttpServer server = serve(seen, 200, stored().replace(row, row + "," + row), "{}");
        try {
            assertEquals(1, run(home, server, "notifications-route", "backup_failure", "enabled=false").exit());
            assertEquals(List.of("GET"), seen.stream().map(Seen::method).toList());
        } finally {
            server.stop(0);
        }
    }

    @Test
    void aFailedReadIsPrintedAndNotFollowedByAPut(@TempDir Path home) throws Exception {
        List<Seen> seen = new CopyOnWriteArrayList<>();
        HttpServer server = serve(seen, 500, "{\"error\":\"boom\"}", "{}");
        try {
            Result result = run(home, server, "notifications-route", "backup_failure", "enabled=false");
            assertEquals(1, result.exit());
            assertTrue(result.err().contains("HTTP 500") && result.err().contains("boom"), result.err());
            assertEquals(List.of("GET"), seen.stream().map(Seen::method).toList());
        } finally {
            server.stop(0);
        }
    }

    @Test
    void theServersRefusalOfASaveIsPrintedAsSent(@TempDir Path home) throws Exception {
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/", exchange -> {
            boolean get = "GET".equals(exchange.getRequestMethod());
            byte[] response = (get ? stored() : "{\"code\":\"INVALID_SETTINGS\",\"problems\":[\"not an e-mail address: nonsense\"]}")
                    .getBytes(StandardCharsets.UTF_8);
            exchange.sendResponseHeaders(get ? 200 : 400, response.length);
            exchange.getResponseBody().write(response);
            exchange.close();
        });
        server.start();
        try {
            Result result = run(home, server, "notifications-route", "backup_failure", "recipients=nonsense");
            assertEquals(1, result.exit());
            assertTrue(result.err().contains("HTTP 400") && result.err().contains("not an e-mail address: nonsense"), result.err());
        } finally {
            server.stop(0);
        }
    }

    @Test
    void testMailWithATypePostsThatTypeAndSaysWhichDataItCarried(@TempDir Path home) throws Exception {
        List<Seen> seen = new CopyOnWriteArrayList<>();
        HttpServer server = serve(seen, 200, stored(), "{\"sent\":true,\"data\":\"sample\",\"detail\":\"accepted by the relay for 1 recipient(s)\"}");
        try {
            Result result = run(home, server, "notifications-test", "mail", "backup_failure");
            assertEquals(0, result.exit(), result.err());
            assertEquals(1, seen.size());
            assertEquals("POST", seen.get(0).method());
            assertEquals("/api/v2/config/notifications/test-mail", seen.get(0).path());
            assertEquals("{\"type\":\"backup_failure\"}", seen.get(0).body());
            assertEquals("csrf-token-1", seen.get(0).csrf());
            assertTrue(result.out().contains("\"data\":\"sample\""), result.out());
            assertTrue(result.err().contains("sample data"), result.err());
        } finally {
            server.stop(0);
        }
    }

    @Test
    void testMailWithoutATypeKeepsTheEmptyBodyAndSyslogIsUnchanged(@TempDir Path home) throws Exception {
        List<Seen> seen = new CopyOnWriteArrayList<>();
        HttpServer server = serve(seen, 200, stored(), "{\"sent\":true,\"detail\":\"ok\"}");
        try {
            assertEquals(0, run(home, server, "notifications-test", "mail").exit());
            assertEquals("POST /api/v2/config/notifications/test-mail {}", seen.get(0).method() + " " + seen.get(0).path() + " " + seen.get(0).body());
            assertEquals(0, run(home, server, "notifications-test", "syslog").exit());
            assertEquals("POST /api/v2/config/notifications/test-syslog {}", seen.get(1).method() + " " + seen.get(1).path() + " " + seen.get(1).body());
        } finally {
            server.stop(0);
        }
    }

    @Test
    void testMailWithAnUnknownTypeMakesNoCall(@TempDir Path home) throws Exception {
        List<Seen> seen = new CopyOnWriteArrayList<>();
        HttpServer server = serve(seen, 200, stored(), "{}");
        try {
            Result result = run(home, server, "notifications-test", "mail", "nonsense");
            assertEquals(2, result.exit());
            assertTrue(result.err().contains("unknown notification type"), result.err());
            assertEquals(2, run(home, server, "notifications-test").exit());
            assertEquals(2, run(home, server, "notifications-test", "mail", "backup_failure", "job_failure").exit());
            assertEquals(List.of(), seen);
            assertFalse(result.out().contains("sent"));
        } finally {
            server.stop(0);
        }
    }
}
