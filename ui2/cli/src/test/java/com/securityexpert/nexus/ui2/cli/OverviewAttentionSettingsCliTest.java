package com.securityexpert.nexus.ui2.cli;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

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
 * CLI parity for Administration > Home attention thresholds (standing directive {@code cli_parity_for_every_ui_action}): the two
 * commands send the screen's own route and body, an unknown key, a repeated key or a number outside its range is usage and never
 * a call, and the controller and the route table still carry the routes. The cli module does not depend on the service module,
 * so the mappings are read from the service sources next to this module.
 */
class OverviewAttentionSettingsCliTest {
    private static final Path SERVICE = Path.of("..", "service", "src", "main", "java", "com", "securityexpert", "nexus", "ui2", "service");
    private static final String ROUTE = "/api/v2/overview/attention-settings";

    private record Seen(String call, String body) {}

    private interface Body {
        void run(NexusSessionCli cli, List<Seen> seen) throws Exception;
    }

    private static void withServer(Path home, Body body) throws Exception {
        List<Seen> seen = new ArrayList<>();
        HttpServer server = HttpServer.create(new InetSocketAddress("127.0.0.1", 0), 0);
        server.createContext("/", exchange -> {
            String sent = new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8);
            seen.add(new Seen(exchange.getRequestMethod() + " " + exchange.getRequestURI(), sent));
            byte[] out = "{\"backup_stale_days\":7}".getBytes(StandardCharsets.UTF_8);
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

    @Test
    @DisplayName("overview-attention-settings reads and -set writes the screen's route and body")
    void commandsSendTheScreensRoutes(@TempDir Path home) throws Exception {
        withServer(home, (cli, seen) -> {
            assertEquals(0, cli.run(new String[] {"overview-attention-settings"}));
            assertEquals(new Seen("GET " + ROUTE, ""), seen.get(0));
            seen.clear();
            assertEquals(0, cli.run(new String[] {"overview-attention-settings-set", "backup_stale_days=14"}));
            assertEquals(new Seen("PUT " + ROUTE, "{\"backup_stale_days\":14}"), seen.get(0));
            seen.clear();
            assertEquals(0, cli.run(new String[] {"overview-attention-settings-set", "backup_stale_days=14", "license_soon_days=45", "change_window_days=3"}));
            assertEquals("{\"backup_stale_days\":14,\"license_soon_days\":45,\"change_window_days\":3}", seen.get(0).body());
            seen.clear();
            assertEquals(0, cli.run(new String[] {"overview-attention-settings-set", "backup_stale_days=default", "license_soon_days=default", "change_window_days=default"}));
            assertEquals("{\"backup_stale_days\":7,\"license_soon_days\":30,\"change_window_days\":7}", seen.get(0).body(), "default sends the numbers the service declares");
            seen.clear();
            for (String edge : new String[] {"backup_stale_days=1", "backup_stale_days=90", "license_soon_days=1", "license_soon_days=59", "change_window_days=1", "change_window_days=31"}) {
                assertEquals(0, cli.run(new String[] {"overview-attention-settings-set", edge}), edge);
            }
            assertEquals(6, seen.size());
        });
    }

    @Test
    @DisplayName("a missing, foreign, repeated or out-of-range argument is usage and never a call")
    void usageErrorsSendNothing(@TempDir Path home) throws Exception {
        withServer(home, (cli, seen) -> {
            String set = "overview-attention-settings-set";
            assertEquals(2, cli.run(new String[] {set}));
            assertEquals(2, cli.run(new String[] {set, "backup_stale_days"}));
            assertEquals(2, cli.run(new String[] {set, "days=30"}));
            assertEquals(2, cli.run(new String[] {set, "backup_stale_days=14", "backup_stale_days=15"}));
            assertEquals(2, cli.run(new String[] {set, "backup_stale_days=14", "license_soon_days=45", "change_window_days=3", "extra=1"}));
            assertEquals(2, cli.run(new String[] {set, "backup_stale_days=0"}));
            assertEquals(2, cli.run(new String[] {set, "backup_stale_days=91"}));
            assertEquals(2, cli.run(new String[] {set, "license_soon_days=60"}));
            assertEquals(2, cli.run(new String[] {set, "license_soon_days=0"}));
            assertEquals(2, cli.run(new String[] {set, "change_window_days=32"}));
            assertEquals(2, cli.run(new String[] {set, "change_window_days=abc"}));
            assertEquals(2, cli.run(new String[] {set, "change_window_days=-1"}));
            assertEquals(2, cli.run(new String[] {set, "change_window_days="}));
            assertEquals(2, cli.run(new String[] {"overview-attention-settings", "extra"}));
            assertTrue(seen.isEmpty(), seen.toString());
        });
    }

    @Test
    @DisplayName("the usage text names both commands, the three keys, their ranges and defaults")
    void theUsageNamesTheKeysAndRanges() {
        var captured = new ByteArrayOutputStream();
        PrintStream original = System.out;
        System.setOut(new PrintStream(captured, true, StandardCharsets.UTF_8));
        try {
            OverviewAttentionSettingsCli.printUsage();
        } finally {
            System.setOut(original);
        }
        String text = captured.toString(StandardCharsets.UTF_8);
        for (String word : new String[] {"overview-attention-settings", "overview-attention-settings-set", "backup_stale_days 1-90 (default 7)",
                "license_soon_days 1-59 (30)", "change_window_days 1-31 (7)", "security_admin"}) {
            assertTrue(text.contains(word), word);
        }
    }

    @Test
    @DisplayName("the controller and the route table still carry the routes the commands send")
    void theServiceStillMapsTheRoutes() throws Exception {
        String controller = Files.readString(SERVICE.resolve(Path.of("overview", "OverviewAttentionSettingsController.java")), StandardCharsets.UTF_8);
        assertTrue(controller.contains("@GetMapping(\"" + ROUTE + "\")"), "the read route moved; extend OverviewAttentionSettingsCli");
        assertTrue(controller.contains("@PutMapping(\"" + ROUTE + "\")"), "the write route moved; extend OverviewAttentionSettingsCli");
        String routes = Files.readString(SERVICE.resolve(Path.of("security", "routes", "PlatformRoutes.java")), StandardCharsets.UTF_8);
        assertTrue(routes.contains("\"GET " + ROUTE + "\", ActionRegistry.SYSTEM_STATUS_READ"));
        assertTrue(routes.contains("\"PUT " + ROUTE + "\", ActionRegistry.OVERVIEW_ATTENTION_SETTINGS_WRITE"));
        assertEquals(ROUTE, OverviewAttentionSettingsCli.ROUTE);
    }
}
