package com.securityexpert.nexus.ui2.cli;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.file.Path;
import java.util.List;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/** {@code audit-logs}, {@code roles}, {@code role <id>}: read only, the server's answer printed as it comes, no role write verb. */
class AuditRolesCliTest {

    private static final String CORRELATION = "11111111-2222-3333-4444-555555555555";
    private static final String EVENTS = "{\"events\":["
            + "{\"id\":2,\"occurred_at\":\"2026-12-09T10:00:00Z\",\"actor\":\"actor-b\",\"action\":\"rbac_role_read\",\"outcome\":\"SUCCESS\","
            + "\"target\":\"-\",\"product_module\":\"platform\",\"correlation_id\":\"" + CORRELATION + "\"},"
            + "{\"id\":1,\"occurred_at\":\"2026-12-09T09:00:00Z\",\"actor\":\"actor-a\",\"action\":\"job_cancel\",\"outcome\":\"DENIED\","
            + "\"target\":\"job-1\",\"product_module\":null,\"correlation_id\":null}]}";
    private static final String ROLES = "[{\"id\":\"r-1\",\"name\":\"Security Admin\",\"tokenString\":\"security_admin\","
            + "\"description\":\"Full control\",\"isSystem\":true,\"permissions\":[\"policy.read\",\"audit.read\"]},"
            + "{\"id\":\"r-2\",\"name\":\"Night Watch\",\"tokenString\":\"night_watch\",\"description\":\"Reads\","
            + "\"isSystem\":false,\"permissions\":[]}]";

    private int run(RecordingServer server, Path home, String[] out, String... args) throws Exception {
        NexusSessionCli cli = server.cli(home);
        int[] code = new int[1];
        String[] captured = RecordingServer.capture(() -> {
            try {
                code[0] = cli.run(args);
            } catch (Exception e) {
                throw new IllegalStateException(e);
            }
        });
        out[0] = captured[0];
        out[1] = captured[1];
        return code[0];
    }

    @Test
    void auditLogsWithoutFiltersCallsTheRouteWithNoQueryAndPrintsNewestFirstAsSent(@TempDir Path home) throws Exception {
        try (RecordingServer server = new RecordingServer(200, EVENTS)) {
            String[] out = new String[2];
            assertEquals(0, run(server, home, out, "audit-logs"));
            assertEquals(List.of("GET /audit-logs"), server.lines());
            String[] lines = out[0].strip().split("\n");
            assertEquals(3, lines.length);
            assertTrue(lines[0].startsWith("2 events"));
            assertTrue(lines[0].contains("filter: none"));
            assertTrue(lines[1].contains("2026-12-09T10:00:00Z") && lines[1].contains("actor=actor-b")
                    && lines[1].contains("action=rbac_role_read") && lines[1].contains("outcome=SUCCESS")
                    && lines[1].contains("module=platform") && lines[1].contains("correlation=" + CORRELATION));
            assertTrue(lines[2].contains("actor=actor-a") && lines[2].contains("module=-") && lines[2].contains("correlation=-")
                    && lines[2].contains("outcome=DENIED") && lines[2].contains("target=job-1"));
        }
    }

    @Test
    void auditLogsSendsBothFiltersEncodedAndNamesThemInTheHeader(@TempDir Path home) throws Exception {
        try (RecordingServer server = new RecordingServer(200, "{\"events\":[]}")) {
            String[] out = new String[2];
            assertEquals(0, run(server, home, out, "audit-logs", "--module", "platform", "--correlation", CORRELATION));
            assertEquals(List.of("GET /audit-logs"), server.lines());
        }
        try (RecordingServer server = new RecordingServer(200, "{\"events\":[]}")) {
            String[] out = new String[2];
            assertEquals(0, run(server, home, out, "audit-logs", "--module", "a b&c", "--correlation", CORRELATION));
            assertTrue(out[0].startsWith("0 events"));
            assertTrue(out[0].contains("module=a b&c") && out[0].contains("correlation=" + CORRELATION));
        }
    }

    @Test
    void auditLogsQueryIsPercentEncoded(@TempDir Path home) throws Exception {
        java.util.List<String> queries = new java.util.ArrayList<>();
        com.sun.net.httpserver.HttpServer raw = com.sun.net.httpserver.HttpServer.create(new java.net.InetSocketAddress("127.0.0.1", 0), 0);
        raw.createContext("/", exchange -> {
            queries.add(String.valueOf(exchange.getRequestURI().getRawQuery()));
            byte[] bytes = "{\"events\":[]}".getBytes(java.nio.charset.StandardCharsets.UTF_8);
            exchange.sendResponseHeaders(200, bytes.length);
            exchange.getResponseBody().write(bytes);
            exchange.close();
        });
        raw.start();
        try {
            NexusSessionCli cli = new NexusSessionCli(home);
            cli.saveSession(new NexusSessionCli.Session("http://127.0.0.1:" + raw.getAddress().getPort(), "c", "t"));
            RecordingServer.capture(() -> {
                try {
                    cli.run(new String[] {"audit-logs", "--module", "a b&c", "--correlation", CORRELATION});
                } catch (Exception e) {
                    throw new IllegalStateException(e);
                }
            });
        } finally {
            raw.stop(0);
        }
        assertEquals(1, queries.size());
        assertTrue(queries.get(0).startsWith("product_module=a%20b%26c&correlation_id=" + CORRELATION)
                || queries.get(0).startsWith("product_module=a+b%26c&correlation_id=" + CORRELATION), queries.get(0));
    }

    @Test
    void aBadFilterIsTheServersWordsAndANonZeroExit(@TempDir Path home) throws Exception {
        try (RecordingServer server = new RecordingServer(400, "{\"error\":\"PRODUCT_MODULE_INVALID\"}")) {
            String[] out = new String[2];
            assertEquals(1, run(server, home, out, "audit-logs", "--module", "nonsense"));
            assertTrue(out[1].contains("PRODUCT_MODULE_INVALID"));
            assertEquals("", out[0]);
        }
    }

    @Test
    void aBodyWithoutEventsOrUnreadableIsAnErrorNeverZeroEvents(@TempDir Path home) throws Exception {
        for (String body : List.of("{\"other\":[]}", "[]", "not json", "{\"events\":[1]}", "{\"events\":")) {
            try (RecordingServer server = new RecordingServer(200, body)) {
                String[] out = new String[2];
                assertEquals(1, run(server, home, out, "audit-logs"), body);
                assertFalse(out[0].contains("0 events"), body);
                assertFalse(out[1].isBlank(), body);
            }
        }
    }

    @Test
    void rolesPrintTheCountLineAndOneLinePerRole(@TempDir Path home) throws Exception {
        try (RecordingServer server = new RecordingServer(200, ROLES)) {
            String[] out = new String[2];
            assertEquals(0, run(server, home, out, "roles"));
            assertEquals(List.of("GET /roles"), server.lines());
            String[] lines = out[0].strip().split("\n");
            assertEquals(3, lines.length);
            assertTrue(lines[0].startsWith("2 roles"));
            assertTrue(lines[1].contains("Security Admin") && lines[1].contains("token=security_admin")
                    && lines[1].contains("built-in=yes") && lines[1].contains("permissions=2") && lines[1].contains("Full control"));
            assertTrue(lines[2].contains("Night Watch") && lines[2].contains("built-in=no") && lines[2].contains("permissions=0"));
        }
    }

    @Test
    void roleShowsOnePermissionPerLineAndAnUnknownIdFails(@TempDir Path home) throws Exception {
        try (RecordingServer server = new RecordingServer(200, ROLES)) {
            String[] out = new String[2];
            assertEquals(0, run(server, home, out, "role", "r-1"));
            assertEquals(List.of("GET /roles"), server.lines());
            assertTrue(out[0].contains("Security Admin") && out[0].contains("2 permissions"));
            assertTrue(out[0].contains("\n  policy.read\n") && out[0].contains("\n  audit.read\n"));
            assertFalse(out[0].contains("Night Watch"));
            assertEquals(1, run(server, home, out, "role", "r-9"));
            assertTrue(out[1].contains("role not found"));
        }
    }

    @Test
    void aRefusalIsPrintedWithTheServersWordsAndTheAuthExitCode(@TempDir Path home) throws Exception {
        try (RecordingServer server = new RecordingServer(403, "{\"error\":\"FORBIDDEN\"}")) {
            String[] out = new String[2];
            assertEquals(3, run(server, home, out, "roles"));
            assertTrue(out[1].contains("403") && out[1].contains("FORBIDDEN"));
            assertEquals(3, run(server, home, out, "role", "r-1"));
            assertEquals(3, run(server, home, out, "audit-logs"));
        }
    }

    @Test
    void aMalformedCommandSendsNothing(@TempDir Path home) throws Exception {
        try (RecordingServer server = new RecordingServer(200, ROLES)) {
            String[] out = new String[2];
            assertEquals(2, run(server, home, out, "audit-logs", "--module"));
            assertEquals(2, run(server, home, out, "audit-logs", "--bogus", "x"));
            assertEquals(2, run(server, home, out, "audit-logs", "x"));
            assertEquals(2, run(server, home, out, "roles", "extra"));
            assertEquals(2, run(server, home, out, "role"));
            assertTrue(server.seen.isEmpty());
        }
    }

    @Test
    void theUsageNamesTheThreeVerbsAndNoRoleWriteVerbExists() throws Exception {
        String usage = RecordingServer.usageText();
        assertTrue(usage.contains(AuditRolesCli.USAGE_AUDIT) && usage.contains(AuditRolesCli.USAGE_ROLES) && usage.contains(AuditRolesCli.USAGE_ROLE));
        assertFalse(usage.contains("role-create") || usage.contains("role-delete") || usage.contains("role-update"));
        assertTrue(RecordingServer.doc().contains("`audit-logs [--module <wireValue>] [--correlation <uuid>]`"));
    }
}
