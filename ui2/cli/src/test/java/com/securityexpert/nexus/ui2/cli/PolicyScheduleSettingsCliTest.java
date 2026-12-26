package com.securityexpert.nexus.ui2.cli;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.sun.net.httpserver.HttpServer;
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
 * CLI parity for Administration > Policy schedules (standing directive {@code cli_parity_for_every_ui_action}): the two
 * commands send the screen's own routes and body, and the controller and the route table still carry those routes. The cli
 * module does not depend on the service module, so the mappings are read from the service sources next to this module.
 */
class PolicyScheduleSettingsCliTest {
    private static final Path SERVICE = Path.of("..", "service", "src", "main", "java", "com", "securityexpert", "nexus", "ui2", "service");
    private static final String ROUTE = "/api/v2/policy/schedule-settings";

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
            byte[] out = "{\"expiring_horizon_days\":14}".getBytes(StandardCharsets.UTF_8);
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
    @DisplayName("policy-schedule-settings reads and -set writes the screen's route and body")
    void commandsSendTheScreensRoutes(@TempDir Path home) throws Exception {
        withServer(home, (cli, seen) -> {
            assertEquals(0, cli.run(new String[] {"policy-schedule-settings"}));
            assertEquals(new Seen("GET " + ROUTE, ""), seen.get(0));
            seen.clear();
            assertEquals(0, cli.run(new String[] {"policy-schedule-settings-set", "expiring_horizon_days=30"}));
            assertEquals(new Seen("PUT " + ROUTE, "{\"expiring_horizon_days\":30}"), seen.get(0));
            seen.clear();
            assertEquals(0, cli.run(new String[] {"policy-schedule-settings-set", "expiring_horizon_days=default"}));
            assertEquals("{\"expiring_horizon_days\":14}", seen.get(0).body(), "default sends the 14 days the service declares");
            seen.clear();
            // Values the service refuses are still sent as typed, so the refusal names the range in the server's words.
            assertEquals(0, cli.run(new String[] {"policy-schedule-settings-set", "expiring_horizon_days=0"}));
            assertEquals("{\"expiring_horizon_days\":0}", seen.get(0).body());
            assertEquals(0, cli.run(new String[] {"policy-schedule-settings-set", "expiring_horizon_days=abc"}));
            assertEquals("{\"expiring_horizon_days\":\"abc\"}", seen.get(1).body());
        });
    }

    @Test
    @DisplayName("unused_days is sent alone or with the horizon, default sends 180, odd values are sent as typed")
    void theUnusedThresholdKeyIsSentAsTyped(@TempDir Path home) throws Exception {
        withServer(home, (cli, seen) -> {
            assertEquals(0, cli.run(new String[] {"policy-schedule-settings-set", "unused_days=180"}));
            assertEquals(new Seen("PUT " + ROUTE, "{\"unused_days\":180}"), seen.get(0));
            seen.clear();
            assertEquals(0, cli.run(new String[] {"policy-schedule-settings-set", "unused_days=default"}));
            assertEquals("{\"unused_days\":180}", seen.get(0).body(), "default sends the 180 days the service declares");
            seen.clear();
            assertEquals(0, cli.run(new String[] {"policy-schedule-settings-set", "expiring_horizon_days=default", "unused_days=365"}));
            assertEquals("{\"expiring_horizon_days\":14,\"unused_days\":365}", seen.get(0).body(), "both keys in one call, in the order typed");
            seen.clear();
            assertEquals(0, cli.run(new String[] {"policy-schedule-settings-set", "unused_days=3651", "expiring_horizon_days=30"}));
            assertEquals("{\"unused_days\":3651,\"expiring_horizon_days\":30}", seen.get(0).body());
            seen.clear();
            assertEquals(0, cli.run(new String[] {"policy-schedule-settings-set", "unused_days=abc"}));
            assertEquals("{\"unused_days\":\"abc\"}", seen.get(0).body(), "the service refuses it in its own words");
            seen.clear();
            assertEquals(2, cli.run(new String[] {"policy-schedule-settings-set", "unused_days=30", "unused_days=40"}));
            assertEquals(2, cli.run(new String[] {"policy-schedule-settings-set", "unused_days=30", "expiring_horizon_days=7", "extra=1"}));
            assertEquals(2, cli.run(new String[] {"policy-schedule-settings-set", "unused_days"}));
            assertTrue(seen.isEmpty(), seen.toString());
        });
    }

    @Test
    @DisplayName("snapshot_stale_hours and snapshot_old_days are sent alone, together and with the older keys; default sends 24 and 7")
    void theSnapshotFreshnessKeysAreSentAsTyped(@TempDir Path home) throws Exception {
        withServer(home, (cli, seen) -> {
            assertEquals(0, cli.run(new String[] {"policy-schedule-settings-set", "snapshot_stale_hours=12"}));
            assertEquals(new Seen("PUT " + ROUTE, "{\"snapshot_stale_hours\":12}"), seen.get(0));
            seen.clear();
            assertEquals(0, cli.run(new String[] {"policy-schedule-settings-set", "snapshot_old_days=default"}));
            assertEquals("{\"snapshot_old_days\":7}", seen.get(0).body(), "default sends the 7 days the service declares");
            seen.clear();
            assertEquals(0, cli.run(new String[] {"policy-schedule-settings-set", "snapshot_stale_hours=default"}));
            assertEquals("{\"snapshot_stale_hours\":24}", seen.get(0).body(), "default sends the 24 hours the service declares");
            seen.clear();
            assertEquals(0, cli.run(new String[] {"policy-schedule-settings-set", "snapshot_stale_hours=8", "snapshot_old_days=3",
                    "expiring_horizon_days=30", "unused_days=120"}));
            assertEquals("{\"snapshot_stale_hours\":8,\"snapshot_old_days\":3,\"expiring_horizon_days\":30,\"unused_days\":120}", seen.get(0).body(),
                    "all four keys in one call, in the order typed");
            seen.clear();
            assertEquals(0, cli.run(new String[] {"policy-schedule-settings-set", "snapshot_stale_hours=169", "snapshot_old_days=abc"}));
            assertEquals("{\"snapshot_stale_hours\":169,\"snapshot_old_days\":\"abc\"}", seen.get(0).body(), "the service refuses both in its own words");
            seen.clear();
            assertEquals(2, cli.run(new String[] {"policy-schedule-settings-set", "snapshot_old_days=3", "snapshot_old_days=4"}));
            assertEquals(2, cli.run(new String[] {"policy-schedule-settings-set", "snapshot_stale_hours=8", "snapshot_old_days=3",
                    "expiring_horizon_days=30", "unused_days=120", "extra=1"}));
            assertTrue(seen.isEmpty(), seen.toString());
        });
    }

    @Test
    @DisplayName("history_object_cap is sent alone and with the older keys; default sends the 200 the service declares; five keys are the most")
    void theHistoryObjectCapKeyIsSentAsTyped(@TempDir Path home) throws Exception {
        withServer(home, (cli, seen) -> {
            assertEquals(0, cli.run(new String[] {"policy-schedule-settings-set", "history_object_cap=50"}));
            assertEquals(new Seen("PUT " + ROUTE, "{\"history_object_cap\":50}"), seen.get(0));
            seen.clear();
            assertEquals(0, cli.run(new String[] {"policy-schedule-settings-set", "history_object_cap=default"}));
            assertEquals("{\"history_object_cap\":200}", seen.get(0).body(), "default sends the 200 the service declares");
            seen.clear();
            assertEquals(0, cli.run(new String[] {"policy-schedule-settings-set", "snapshot_stale_hours=8", "snapshot_old_days=3",
                    "expiring_horizon_days=30", "unused_days=120", "history_object_cap=2000"}));
            assertEquals("{\"snapshot_stale_hours\":8,\"snapshot_old_days\":3,\"expiring_horizon_days\":30,\"unused_days\":120,\"history_object_cap\":2000}",
                    seen.get(0).body(), "all five keys in one call, in the order typed");
            seen.clear();
            assertEquals(0, cli.run(new String[] {"policy-schedule-settings-set", "history_object_cap=2001"}));
            assertEquals("{\"history_object_cap\":2001}", seen.get(0).body(), "the service refuses it in its own words");
            seen.clear();
            assertEquals(0, cli.run(new String[] {"policy-schedule-settings-set", "history_object_cap=abc"}));
            assertEquals("{\"history_object_cap\":\"abc\"}", seen.get(0).body());
            seen.clear();
            assertEquals(2, cli.run(new String[] {"policy-schedule-settings-set", "history_object_cap=3", "history_object_cap=4"}));
            assertEquals(2, cli.run(new String[] {"policy-schedule-settings-set", "snapshot_stale_hours=8", "snapshot_old_days=3",
                    "expiring_horizon_days=30", "unused_days=120", "history_object_cap=2000", "extra=1"}));
            assertTrue(seen.isEmpty(), seen.toString());
        });
    }

    @Test
    @DisplayName("protected_sites is repeated once per location, none sends the empty list, and both at once is usage")
    void theProtectedSitesAreSentAsOneList(@TempDir Path home) throws Exception {
        withServer(home, (cli, seen) -> {
            assertEquals(0, cli.run(new String[] {"policy-schedule-settings-set", "protected_sites=SITE-TEST-A", "unused_days=180",
                    "protected_sites=Site Test, B"}));
            assertEquals(new Seen("PUT " + ROUTE, "{\"protected_sites\":[\"SITE-TEST-A\",\"Site Test, B\"],\"unused_days\":180}"), seen.get(0));
            seen.clear();
            assertEquals(0, cli.run(new String[] {"policy-schedule-settings-set", "protected_sites=none"}));
            assertEquals("{\"protected_sites\":[]}", seen.get(0).body());
            seen.clear();
            assertEquals(2, cli.run(new String[] {"policy-schedule-settings-set", "protected_sites="}));
            assertEquals(2, cli.run(new String[] {"policy-schedule-settings-set", "protected_sites=SITE-TEST-A", "protected_sites=none"}));
            assertEquals(2, cli.run(new String[] {"policy-schedule-settings-set", "protected_sites=none", "protected_sites=SITE-TEST-A"}));
            assertTrue(seen.isEmpty(), seen.toString());
        });
    }

    @Test
    @DisplayName("the usage lines name the history object cap, its default and its range")
    void theUsageLinesNameTheHistoryObjectCap() throws Exception {
        String source = Files.readString(Path.of("src", "main", "java", "com", "securityexpert", "nexus", "ui2", "cli", "NexusSessionCli.java"), StandardCharsets.UTF_8);
        assertTrue(source.contains("snapshot_old_days=N|default history_object_cap=N|default"));
        assertTrue(source.contains("how many object definitions the policy history keeps per change (1 to 2000, default 200)"));
        assertEquals(200, NexusSessionCli.POLICY_HISTORY_OBJECT_CAP_DEFAULT, "the CLI default word is the installation default of the service");
    }

    @Test
    @DisplayName("the usage lines name all four keys, their defaults and ranges")
    void theUsageLinesNameTheSnapshotKeys() throws Exception {
        String source = Files.readString(Path.of("src", "main", "java", "com", "securityexpert", "nexus", "ui2", "cli", "NexusSessionCli.java"), StandardCharsets.UTF_8);
        assertTrue(source.contains("snapshot_stale_hours=N|default snapshot_old_days=N|default"));
        assertTrue(source.contains("stored policy snapshot counts as stale (1 to 168, default 24) and after how many days as old (1 to 90, default 7)"));
        assertEquals(24, NexusSessionCli.POLICY_SNAPSHOT_STALE_DEFAULT_HOURS);
        assertEquals(7, NexusSessionCli.POLICY_SNAPSHOT_OLD_DEFAULT_DAYS);
        assertEquals(180, NexusSessionCli.POLICY_UNUSED_DEFAULT_DAYS, "the CLI default word is the installation default of the service");
    }

    @Test
    @DisplayName("the usage lines name both keys")
    void theUsageLinesNameBothKeys() throws Exception {
        String source = Files.readString(Path.of("src", "main", "java", "com", "securityexpert", "nexus", "ui2", "cli", "NexusSessionCli.java"), StandardCharsets.UTF_8);
        assertTrue(source.contains("policy-schedule-settings-set expiring_horizon_days=N|default unused_days=N|default"));
        assertTrue(source.contains("without a hit a rule counts as unused (1 to 3650, default 180)"));
    }

    @Test
    @DisplayName("a missing, odd or foreign key is usage and never a call")
    void usageErrorsSendNothing(@TempDir Path home) throws Exception {
        withServer(home, (cli, seen) -> {
            assertEquals(2, cli.run(new String[] {"policy-schedule-settings-set"}));
            assertEquals(2, cli.run(new String[] {"policy-schedule-settings-set", "expiring_horizon_days"}));
            assertEquals(2, cli.run(new String[] {"policy-schedule-settings-set", "days=30"}));
            assertEquals(2, cli.run(new String[] {"policy-schedule-settings-set", "expiring_horizon_days=30", "extra=1"}));
            assertTrue(seen.isEmpty(), seen.toString());
        });
    }

    @Test
    @DisplayName("the controller and the route table still carry the routes the commands send")
    void theServiceStillMapsTheRoutes() throws Exception {
        String controller = Files.readString(SERVICE.resolve(Path.of("policy", "PolicyScheduleSettingsController.java")), StandardCharsets.UTF_8);
        assertTrue(controller.contains("@GetMapping(\"" + ROUTE + "\")"), "the read route moved; extend NexusSessionCli");
        assertTrue(controller.contains("@PutMapping(\"" + ROUTE + "\")"), "the write route moved; extend NexusSessionCli");
        String routes = Files.readString(SERVICE.resolve(Path.of("security", "routes", "PolicyRoutes.java")), StandardCharsets.UTF_8);
        assertTrue(routes.contains("\"GET " + ROUTE + "\", ActionRegistry.POLICY_READ"));
        assertTrue(routes.contains("\"PUT " + ROUTE + "\", ActionRegistry.POLICY_SCHEDULE_SETTINGS_WRITE"));
        assertEquals(ROUTE, NexusSessionCli.POLICY_SCHEDULE_SETTINGS);
    }
}
