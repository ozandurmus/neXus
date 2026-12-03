package com.securityexpert.nexus.ui2.cli;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.sun.net.httpserver.HttpServer;
import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.List;
import java.util.concurrent.CopyOnWriteArrayList;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/**
 * CLI parity for Settings > Notifications' relay credential (SCRIPT_EXECUTION_CONTRACT 3.5): the verb shows and sets the
 * reference id through the screen's own routes and never sends or prints anything but that id.
 */
class NotificationRelayCredentialCliTest {

    private record Seen(String method, String path, String body, String csrf) {
    }

    private static final String SETTINGS = "{\"syslog_enabled\":false,\"smtp_enabled\":true,\"smtp_host\":\"relay.example.test\","
            + "\"smtp_port\":587,\"smtp_starttls\":true,\"smtp_credential_ref\":%s,\"notification_identity\":\"masked\"}";

    private static HttpServer serve(List<Seen> seen, String stored) throws Exception {
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/", exchange -> {
            String body = new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8);
            seen.add(new Seen(exchange.getRequestMethod(), exchange.getRequestURI().toString(), body,
                    exchange.getRequestHeaders().getFirst("X-CSRF-Token")));
            byte[] response = ("GET".equals(exchange.getRequestMethod()) ? stored : body).getBytes(StandardCharsets.UTF_8);
            exchange.sendResponseHeaders(200, response.length);
            exchange.getResponseBody().write(response);
            exchange.close();
        });
        server.start();
        return server;
    }

    private static int[] exitAndOut(NexusSessionCli cli, ByteArrayOutputStream out, String... args) {
        PrintStream oldOut = System.out;
        try {
            System.setOut(new PrintStream(out, true, StandardCharsets.UTF_8));
            return new int[] {cli.run(args)};
        } finally {
            System.setOut(oldOut);
        }
    }

    private static NexusSessionCli cli(Path home, HttpServer server) throws Exception {
        NexusSessionCli cli = new NexusSessionCli(home);
        cli.saveSession(new NexusSessionCli.Session("http://127.0.0.1:" + server.getAddress().getPort(), "opaque-cookie", "csrf-token-1"));
        return cli;
    }

    @Test
    void withoutAnArgumentItPrintsOnlyTheReferenceId(@TempDir Path home) throws Exception {
        List<Seen> seen = new CopyOnWriteArrayList<>();
        HttpServer server = serve(seen, String.format(SETTINGS, "\"ref-mail\""));
        try {
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            assertEquals(0, exitAndOut(cli(home, server), out, "notifications-relay-credential")[0]);
            assertEquals("{\"smtp_credential_ref\":\"ref-mail\"}", out.toString(StandardCharsets.UTF_8).strip());
            assertEquals(1, seen.size());
            assertEquals("GET", seen.get(0).method());
            assertEquals("/api/v2/config/notifications", seen.get(0).path());
        } finally {
            server.stop(0);
        }
    }

    @Test
    void aReferenceIsSavedThroughTheScreensPutRouteKeepingTheOtherSettings(@TempDir Path home) throws Exception {
        List<Seen> seen = new CopyOnWriteArrayList<>();
        HttpServer server = serve(seen, String.format(SETTINGS, "null"));
        try {
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            assertEquals(0, exitAndOut(cli(home, server), out, "notifications-relay-credential", "ref-mail")[0]);
            assertEquals(2, seen.size());
            Seen put = seen.get(1);
            assertEquals("PUT", put.method());
            assertEquals("/api/v2/config/notifications", put.path());
            assertEquals("csrf-token-1", put.csrf());
            assertEquals(String.format(SETTINGS, "\"ref-mail\""), put.body());
            assertTrue(out.toString(StandardCharsets.UTF_8).contains("\"smtp_credential_ref\":\"ref-mail\""));
        } finally {
            server.stop(0);
        }
    }

    @Test
    void noneClearsTheReferenceAndAFieldMissingFromOlderServersIsAdded(@TempDir Path home) throws Exception {
        List<Seen> seen = new CopyOnWriteArrayList<>();
        HttpServer server = serve(seen, String.format(SETTINGS, "\"ref-mail\""));
        try {
            assertEquals(0, exitAndOut(cli(home, server), new ByteArrayOutputStream(), "notifications-relay-credential", "none")[0]);
            assertEquals(String.format(SETTINGS, "null"), seen.get(1).body());
        } finally {
            server.stop(0);
        }
        seen.clear();
        server = serve(seen, "{\"smtp_enabled\":true}");
        try {
            assertEquals(0, exitAndOut(cli(home, server), new ByteArrayOutputStream(), "notifications-relay-credential", "ref-\"x")[0]);
            assertEquals("{\"smtp_credential_ref\":\"ref-\\\"x\",\"smtp_enabled\":true}", seen.get(1).body());
            assertFalse(seen.get(1).body().toLowerCase().contains("password"));
        } finally {
            server.stop(0);
        }
    }

    @Test
    void mailModeShowsAndSetsOnlyThatFieldThroughTheScreensPutRoute(@TempDir Path home) throws Exception {
        List<Seen> seen = new CopyOnWriteArrayList<>();
        String stored = "{\"smtp_enabled\":true,\"mail_mode\":\"combined\",\"notification_identity\":\"masked\"}";
        HttpServer server = serve(seen, stored);
        try {
            ByteArrayOutputStream out = new ByteArrayOutputStream();
            assertEquals(0, exitAndOut(cli(home, server), out, "notifications-mail-mode")[0]);
            assertEquals("{\"mail_mode\":\"combined\"}", out.toString(StandardCharsets.UTF_8).strip());
            seen.clear();
            assertEquals(0, exitAndOut(cli(home, server), new ByteArrayOutputStream(), "notifications-mail-mode", "per_type")[0]);
            assertEquals("PUT", seen.get(1).method());
            assertEquals("/api/v2/config/notifications", seen.get(1).path());
            assertEquals("csrf-token-1", seen.get(1).csrf());
            assertEquals(stored.replace("\"combined\"", "\"per_type\""), seen.get(1).body());
        } finally {
            server.stop(0);
        }
        seen.clear();
        server = serve(seen, "{\"smtp_enabled\":true}");
        try {
            assertEquals(0, exitAndOut(cli(home, server), new ByteArrayOutputStream(), "notifications-mail-mode", "per_type")[0]);
            assertEquals("{\"mail_mode\":\"per_type\",\"smtp_enabled\":true}", seen.get(1).body());
        } finally {
            server.stop(0);
        }
    }
}
